"""Hash-chained append-only JSONL execution audit ledger with atomic rotation.

Concurrency and durability contract:
- Every append holds an exclusive ``fcntl.flock`` on a permanent sidecar lock
  file (``<ledger>.lock``) for the entire read-validate-rotate-write-sync cycle,
  so concurrent threads or processes cannot fork the SHA-256 chain, write to a
  rotated inode, or lose a record. Readers take a shared lock.
- Every segment write flushes drive write caches via macOS ``fcntl.F_FULLFSYNC``
  with ``os.fsync`` fallback on platforms/mounts where ``F_FULLFSYNC`` is
  unavailable.
- Size-based (``max_bytes``) and UTC-date-based (``rotate_daily``) rotation
  atomically moves completed segments to ``<stem>.<YYYY-MM-DD>.<NNNNNN><suffix>``
  while keeping one unbroken ``seq`` and ``prev_hash`` chain from ``GENESIS_HASH``
  across all rotated and active segments. POSIX only.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import logging
import os
import pathlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Iterator, Mapping

from opd_saathi_gate.event_log import log_event

GENESIS_HASH = "0" * 64
DEFAULT_MAX_LEDGER_BYTES = 10 * 1024 * 1024  # 10 MiB per segment
_LOG = "opd_saathi_gate.audit_ledger"
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class LedgerCorruptError(ValueError):
    """Raised when a ledger segment cannot be parsed or its chain/sequence is broken."""


class DuplicateIdempotencyKeyError(ValueError):
    """Raised by ``append(require_unique_key=True)`` when the key is already recorded."""


def _canonical_json(data: Mapping[str, Any]) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def durable_fsync(fd: int) -> None:
    """Flush OS buffers and drive write caches (macOS F_FULLFSYNC, os.fsync fallback)."""
    fullfsync = getattr(fcntl, "F_FULLFSYNC", None)
    if fullfsync is not None:
        try:
            fcntl.fcntl(fd, fullfsync)
            return
        except OSError:
            os.fsync(fd)
            return
    os.fsync(fd)


def _sync_directory(directory: pathlib.Path) -> None:
    """Flush parent directory metadata after atomic segment rotation."""
    dir_fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


@dataclass(frozen=True)
class LedgerEntry:
    """Single immutable record in the hash-chained audit trail."""

    seq: int
    timestamp_utc: str
    event_type: str
    actor: str
    action: str
    decision: str
    payload_hash: str
    prev_hash: str
    entry_hash: str
    idempotency_key: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def compute_hash(cls, fields: Mapping[str, Any]) -> str:
        body = {k: v for k, v in fields.items() if k != "entry_hash"}
        return _sha256_hex(_canonical_json(body))


def _parse_entries(text: str, *, line_offset: int = 0) -> list[LedgerEntry]:
    entries: list[LedgerEntry] = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            entries.append(LedgerEntry(**json.loads(line)))
        except (ValueError, TypeError) as exc:
            raise LedgerCorruptError(f"corrupt_record_line_{line_offset + idx}:{exc}") from exc
    return entries


class AuditLedger:
    """Append-only JSONL ledger with SHA-256 hash chaining, rotation, and idempotency lookup."""

    def __init__(
        self,
        path: pathlib.Path | str,
        *,
        max_bytes: int | None = DEFAULT_MAX_LEDGER_BYTES,
        rotate_daily: bool = True,
        clock: Callable[[], dt.datetime] | None = None,
    ) -> None:
        if max_bytes is not None and (isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1):
            raise ValueError("max_bytes must be a positive integer or None")
        self.path = pathlib.Path(path)
        self.max_bytes = max_bytes
        self.rotate_daily = bool(rotate_daily)
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._lock_path = self.path.with_name(f"{self.path.name}.lock")
        self._stem = self.path.stem
        self._suffix = self.path.suffix
        self._archive_re = re.compile(
            rf"^{re.escape(self._stem)}\.(\d{{4}}-\d{{2}}-\d{{2}})\.(\d{{6}}){re.escape(self._suffix)}$"
        )

    def _rotated_archives_unlocked(self) -> list[tuple[int, str, pathlib.Path]]:
        if not self.path.parent.exists():
            return []
        found: list[tuple[int, str, pathlib.Path]] = []
        for child in self.path.parent.iterdir():
            match = self._archive_re.match(child.name)
            if match:
                found.append((int(match.group(2)), match.group(1), child))
        found.sort(key=lambda item: (item[0], item[1], item[2].name))
        return found

    @contextlib.contextmanager
    def _shared_lock(self) -> Iterator[None]:
        lock_target: pathlib.Path | None = None
        if self._lock_path.exists():
            lock_target = self._lock_path
        elif self.path.exists():
            lock_target = self.path
        if lock_target is None:
            yield
            return
        with lock_target.open("r", encoding="utf-8") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_SH)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def rotated_paths(self) -> list[pathlib.Path]:
        """Return archived ledger segments in chronological rotation order."""
        if not self.path.parent.exists():
            return []
        with self._shared_lock():
            return [p for _, _, p in self._rotated_archives_unlocked()]

    def segment_paths(self) -> list[pathlib.Path]:
        """Return all existing ledger segments (rotated archives followed by active path)."""
        if not self.path.parent.exists():
            return []
        with self._shared_lock():
            paths = [p for _, _, p in self._rotated_archives_unlocked()]
            if self.path.exists():
                paths.append(self.path)
            return paths

    def _read_rotated_entries_unlocked(
        self, archives: list[tuple[int, str, pathlib.Path]]
    ) -> list[LedgerEntry]:
        entries: list[LedgerEntry] = []
        for _, _, archive_path in archives:
            seg_text = archive_path.read_text(encoding="utf-8")
            if seg_text and not seg_text.endswith("\n"):
                raise LedgerCorruptError(f"torn_final_record_missing_newline:{archive_path.name}")
            seg_entries = _parse_entries(seg_text, line_offset=len(entries))
            entries.extend(seg_entries)
        return entries

    def read_entries(self) -> list[LedgerEntry]:
        if not self.path.parent.exists():
            return []
        with self._shared_lock():
            archives = self._rotated_archives_unlocked()
            if not archives and not self.path.exists():
                return []
            entries = self._read_rotated_entries_unlocked(archives)
            if self.path.exists():
                active_text = self.path.read_text(encoding="utf-8")
                entries.extend(_parse_entries(active_text, line_offset=len(entries)))
            return entries

    def has_idempotency_key(self, key: str) -> bool:
        if not key:
            return False
        return any(e.idempotency_key == key for e in self.read_entries())

    def _should_rotate(
        self,
        *,
        active_entries: list[LedgerEntry],
        active_bytes: int,
        incoming_bytes: int,
        now_date: str,
    ) -> bool:
        if not active_entries or active_bytes <= 0:
            return False
        if self.rotate_daily:
            last_date = active_entries[-1].timestamp_utc[:10]
            if _ISO_DATE_RE.match(last_date) and last_date != now_date:
                return True
        if self.max_bytes is not None and (active_bytes + incoming_bytes) > self.max_bytes:
            return True
        return False

    def _rotate_active_unlocked(
        self,
        *,
        archives: list[tuple[int, str, pathlib.Path]],
        segment_date: str,
        now_date: str,
        entry_count: int,
    ) -> pathlib.Path:
        date_tag = segment_date if _ISO_DATE_RE.match(segment_date) else now_date
        next_idx = (archives[-1][0] + 1) if archives else 1
        archive_path = self.path.with_name(f"{self._stem}.{date_tag}.{next_idx:06d}{self._suffix}")
        if archive_path.exists():
            raise LedgerCorruptError(f"rotation_target_exists:{archive_path.name}")
        with self.path.open("r+b") as old_fh:
            durable_fsync(old_fh.fileno())
        os.replace(self.path, archive_path)
        _sync_directory(self.path.parent)
        log_event(
            _LOG,
            logging.INFO,
            "ledger_rotated",
            path=str(self.path),
            archive=archive_path.name,
            entries=entry_count,
        )
        return archive_path

    def append(
        self,
        *,
        event_type: str,
        actor: str,
        action: str,
        decision: str,
        payload: Mapping[str, Any],
        idempotency_key: str = "",
        metadata: Mapping[str, Any] | None = None,
        require_unique_key: bool = False,
    ) -> LedgerEntry:
        """Append one record under an exclusive lock with atomic rotation and durable fsync.

        With ``require_unique_key=True`` the idempotency check (across all rotated
        and active segments) and the write are one atomic step: a second writer
        with the same key raises ``DuplicateIdempotencyKeyError``.
        A corrupt or torn ledger raises ``LedgerCorruptError``; nothing is rotated or written.
        """
        if require_unique_key and not idempotency_key:
            raise ValueError("require_unique_key=True needs a non-empty idempotency_key")

        payload_hash = _sha256_hex(_canonical_json(payload))
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with self._lock_path.open("a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                archives = self._rotated_archives_unlocked()
                existing = self.path.read_text(encoding="utf-8") if self.path.exists() else ""
                try:
                    entries = self._read_rotated_entries_unlocked(archives)
                    if existing and not existing.endswith("\n"):
                        raise LedgerCorruptError("torn_final_record_missing_newline")
                    active_entries = _parse_entries(existing, line_offset=len(entries))
                    entries.extend(active_entries)
                    for expected_seq, item in enumerate(entries, start=1):
                        if item.seq != expected_seq:
                            raise LedgerCorruptError(
                                f"sequence_gap:last_seq_{entries[-1].seq}_of_{len(entries)}_records"
                            )
                except LedgerCorruptError as exc:
                    log_event(
                        _LOG,
                        logging.ERROR,
                        "ledger_append_refused",
                        reason="ledger_corrupt",
                        path=str(self.path),
                        detail=str(exc)[:200],
                    )
                    raise

                if require_unique_key and any(e.idempotency_key == idempotency_key for e in entries):
                    raise DuplicateIdempotencyKeyError(idempotency_key)

                now_utc = self._clock()
                if now_utc.tzinfo is None:
                    now_utc = now_utc.replace(tzinfo=dt.timezone.utc)
                else:
                    now_utc = now_utc.astimezone(dt.timezone.utc)
                timestamp_utc = now_utc.isoformat(timespec="seconds")
                now_date = timestamp_utc[:10]

                draft: dict[str, Any] = {
                    "seq": len(entries) + 1,
                    "timestamp_utc": timestamp_utc,
                    "event_type": event_type,
                    "actor": actor,
                    "action": action,
                    "decision": decision,
                    "payload_hash": payload_hash,
                    "prev_hash": entries[-1].entry_hash if entries else GENESIS_HASH,
                    "idempotency_key": idempotency_key,
                    "metadata": dict(metadata or {}),
                }
                entry = LedgerEntry(entry_hash=LedgerEntry.compute_hash(draft), **draft)
                line = _canonical_json(asdict(entry)) + "\n"
                active_bytes = len(existing.encode("utf-8"))
                incoming_bytes = len(line.encode("utf-8"))

                rotated = False
                if self._should_rotate(
                    active_entries=active_entries,
                    active_bytes=active_bytes,
                    incoming_bytes=incoming_bytes,
                    now_date=now_date,
                ):
                    self._rotate_active_unlocked(
                        archives=archives,
                        segment_date=active_entries[-1].timestamp_utc[:10],
                        now_date=now_date,
                        entry_count=len(active_entries),
                    )
                    rotated = True

                with self.path.open("a+", encoding="utf-8") as data_fh:
                    data_fh.write(line)
                    data_fh.flush()
                    durable_fsync(data_fh.fileno())
                if rotated:
                    _sync_directory(self.path.parent)
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

        return entry

    def verify_chain(self) -> tuple[bool, str]:
        if not self.path.parent.exists():
            return True, "empty_ledger"

        with self._shared_lock():
            segments = [p for _, _, p in self._rotated_archives_unlocked()]
            if self.path.exists():
                segments.append(self.path)
            if not segments:
                return True, "empty_ledger"

            expected_prev = GENESIS_HASH
            global_idx = 0
            for seg_path in segments:
                raw_text = seg_path.read_text(encoding="utf-8")
                if raw_text and not raw_text.endswith("\n"):
                    return False, f"torn_final_record_missing_newline:{seg_path.name}"
                for raw_line in raw_text.splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    global_idx += 1
                    try:
                        data = json.loads(line)
                        entry = LedgerEntry(**data)
                    except (ValueError, TypeError) as exc:
                        return False, f"corrupt_record_line_{global_idx}:{exc}"

                    if entry.seq != global_idx:
                        return False, f"sequence_mismatch_line_{global_idx}:got_{entry.seq}"
                    if entry.prev_hash != expected_prev:
                        return False, f"prev_hash_mismatch_line_{global_idx}"
                    if LedgerEntry.compute_hash(data) != entry.entry_hash:
                        return False, f"entry_hash_mismatch_line_{global_idx}"

                    expected_prev = entry.entry_hash

            if global_idx == 0:
                return True, "empty_ledger"
            return True, f"verified_{expected_prev[:12]}"
