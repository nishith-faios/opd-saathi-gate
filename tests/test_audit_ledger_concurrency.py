"""Concurrency, durability, and corruption tests for the hash-chained audit ledger."""

from __future__ import annotations

import datetime as dt
import errno
import fcntl
import os
import pathlib
import subprocess
import sys
import threading

import pytest

from opd_saathi_gate.audit_ledger import AuditLedger, DuplicateIdempotencyKeyError, LedgerCorruptError

_SRC = str(pathlib.Path(__file__).resolve().parents[1] / "src")


def _append(ledger: AuditLedger, tag: str, **kwargs: object) -> None:
    ledger.append(
        event_type="concurrency_test",
        actor="tester",
        action="append",
        decision="allow",
        payload={"tag": tag},
        **kwargs,  # type: ignore[arg-type]
    )


def test_concurrent_thread_appends_keep_chain_valid(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    threads_n, per_thread = 8, 25
    errors: list[BaseException] = []
    start = threading.Barrier(threads_n)

    def worker(worker_id: int) -> None:
        ledger = AuditLedger(path)  # separate instance per thread, like separate webhook handlers
        start.wait()
        try:
            for i in range(per_thread):
                _append(ledger, f"t{worker_id}-{i}")
        except BaseException as exc:  # noqa: BLE001 - surfaced through the assertion below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(threads_n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    ledger = AuditLedger(path)
    ok, msg = ledger.verify_chain()
    assert ok is True, msg
    entries = ledger.read_entries()
    assert [e.seq for e in entries] == list(range(1, threads_n * per_thread + 1))


def test_concurrent_process_appends_keep_chain_valid(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    procs_n, per_proc = 4, 25
    script = (
        "import sys\n"
        "from opd_saathi_gate.audit_ledger import AuditLedger\n"
        "ledger = AuditLedger(sys.argv[1])\n"
        "for i in range(int(sys.argv[3])):\n"
        "    ledger.append(event_type='proc_test', actor='tester', action='append', decision='allow',\n"
        "                  payload={'tag': f'{sys.argv[2]}-{i}'})\n"
    )
    env = dict(os.environ, PYTHONPATH=_SRC)
    procs = [
        subprocess.Popen([sys.executable, "-c", script, str(path), f"p{n}", str(per_proc)], env=env)
        for n in range(procs_n)
    ]
    assert [p.wait(timeout=120) for p in procs] == [0] * procs_n

    ledger = AuditLedger(path)
    ok, msg = ledger.verify_chain()
    assert ok is True, msg
    assert len(ledger.read_entries()) == procs_n * per_proc


def test_concurrent_same_idempotency_key_is_recorded_exactly_once(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    threads_n = 12
    outcomes: list[str] = []
    lock = threading.Lock()
    start = threading.Barrier(threads_n)

    def worker() -> None:
        ledger = AuditLedger(path)
        start.wait()
        try:
            _append(ledger, "same-call", idempotency_key="book:exo-dup-1", require_unique_key=True)
            result = "written"
        except DuplicateIdempotencyKeyError:
            result = "duplicate"
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=worker) for _ in range(threads_n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert outcomes.count("written") == 1
    assert outcomes.count("duplicate") == threads_n - 1
    assert len(AuditLedger(path).read_entries()) == 1


def test_require_unique_key_without_key_is_refused(tmp_path: pathlib.Path) -> None:
    ledger = AuditLedger(tmp_path / "audit.jsonl")
    with pytest.raises(ValueError):
        _append(ledger, "x", require_unique_key=True)
    assert ledger.read_entries() == []


def test_torn_final_record_refuses_append_and_leaves_file_untouched(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    _append(ledger, "good")
    with path.open("a", encoding="utf-8") as fh:
        fh.write('{"seq": 2, "timestamp_utc": "2026-12-20T00:00')  # crash mid-write: no newline
    before = path.read_bytes()

    with pytest.raises(LedgerCorruptError):
        _append(ledger, "after-crash")
    assert path.read_bytes() == before


def test_torn_final_record_that_is_complete_json_but_has_no_newline_refuses_append(
    tmp_path: pathlib.Path,
) -> None:
    """Crash after the record bytes but before the newline: the next append must not glue onto it."""
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    _append(ledger, "good-1")
    _append(ledger, "good-2")
    whole = path.read_bytes()
    assert whole.endswith(b"\n")
    path.write_bytes(whole[:-1])  # every record is valid JSON; only the last newline is missing
    before = path.read_bytes()

    with pytest.raises(LedgerCorruptError, match="torn_final_record_missing_newline"):
        _append(ledger, "after-crash")
    assert path.read_bytes() == before
    assert len(before.splitlines()) == 2


def test_corrupt_json_line_refuses_append_and_leaves_file_untouched(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    _append(ledger, "good")
    with path.open("a", encoding="utf-8") as fh:
        fh.write("this is not json\n")
    before = path.read_bytes()

    with pytest.raises(LedgerCorruptError):
        _append(ledger, "after-corruption")
    assert path.read_bytes() == before
    ok, msg = ledger.verify_chain()
    assert ok is False
    assert msg.startswith("corrupt_record_line_2")


def test_deleted_middle_record_is_detected_and_refuses_append(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path)
    for tag in ("a", "b", "c"):
        _append(ledger, tag)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")

    ok, _ = ledger.verify_chain()
    assert ok is False
    with pytest.raises(LedgerCorruptError):
        _append(ledger, "d")


def test_append_takes_exclusive_lock(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_flock = fcntl.flock
    operations: list[int] = []

    def recording_flock(fd: int, operation: int) -> None:
        operations.append(operation)
        real_flock(fd, operation)

    monkeypatch.setattr(fcntl, "flock", recording_flock)
    _append(AuditLedger(tmp_path / "audit.jsonl"), "locked")

    assert fcntl.LOCK_EX in operations
    assert operations[-1] == fcntl.LOCK_UN


def test_append_calls_fullfsync_after_write(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real_fcntl = fcntl.fcntl
    fake_fullfsync = getattr(fcntl, "F_FULLFSYNC", 51)
    monkeypatch.setattr(fcntl, "F_FULLFSYNC", fake_fullfsync, raising=False)
    fullfsync_fds: list[int] = []

    def recording_fcntl(fd: int, cmd: int, arg: int = 0) -> int:
        if cmd == fake_fullfsync:
            fullfsync_fds.append(fd)
            if hasattr(os, "fsync"):
                os.fsync(fd)
            return 0
        return real_fcntl(fd, cmd, arg)

    monkeypatch.setattr(fcntl, "fcntl", recording_fcntl)
    _append(AuditLedger(tmp_path / "audit.jsonl"), "durable-fullfsync")

    assert len(fullfsync_fds) == 1


def test_append_calls_fsync_fallback_when_fullfsync_missing_or_unsupported(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_fsync = os.fsync
    synced: list[int] = []

    def recording_fsync(fd: int) -> None:
        synced.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", recording_fsync)

    # 1. Platforms without fcntl.F_FULLFSYNC fall back to os.fsync.
    monkeypatch.delattr(fcntl, "F_FULLFSYNC", raising=False)
    _append(AuditLedger(tmp_path / "no_attr.jsonl"), "fallback-no-attr")
    assert len(synced) == 1

    # 2. Mounts where fcntl(fd, F_FULLFSYNC) raises ENOTSUP fall back to os.fsync.
    monkeypatch.setattr(fcntl, "F_FULLFSYNC", 51, raising=False)

    def unsupported_fcntl(fd: int, cmd: int, arg: int = 0) -> int:
        if cmd == 51:
            raise OSError(errno.ENOTSUP, "Operation not supported")
        raise AssertionError(f"unexpected fcntl cmd {cmd}")

    monkeypatch.setattr(fcntl, "fcntl", unsupported_fcntl)
    _append(AuditLedger(tmp_path / "enotsup.jsonl"), "fallback-enotsup")
    assert len(synced) == 2


def test_size_based_log_rotation_preserves_hash_chain_and_idempotency(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path, max_bytes=450, rotate_daily=False)

    for idx in range(1, 7):
        entry = ledger.append(
            event_type="rotation_test",
            actor="tester",
            action="append",
            decision="allow",
            payload={"idx": idx},
            idempotency_key=f"rot-key-{idx}",
            require_unique_key=True,
        )
        assert entry.seq == idx

    rotated = ledger.rotated_paths()
    assert len(rotated) == 5
    assert all(p.name.startswith("audit.") and p.name.endswith(".jsonl") for p in rotated)
    assert len(ledger.segment_paths()) == 6

    ok, msg = ledger.verify_chain()
    assert ok is True, msg
    entries = ledger.read_entries()
    assert [e.seq for e in entries] == [1, 2, 3, 4, 5, 6]
    assert ledger.has_idempotency_key("rot-key-1") is True

    # Idempotency uniqueness must hold even when the original record is in an archived segment.
    with pytest.raises(DuplicateIdempotencyKeyError):
        ledger.append(
            event_type="rotation_test",
            actor="tester",
            action="append",
            decision="allow",
            payload={"idx": 99},
            idempotency_key="rot-key-1",
            require_unique_key=True,
        )


def test_date_based_log_rotation_rolls_segment_on_utc_day_change(tmp_path: pathlib.Path) -> None:
    timestamps = iter(
        [
            dt.datetime(2026, 12, 20, 23, 59, 50, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 12, 20, 23, 59, 59, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 12, 21, 0, 0, 2, tzinfo=dt.timezone.utc),
            dt.datetime(2026, 12, 22, 9, 15, 0, tzinfo=dt.timezone.utc),
        ]
    )
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path, max_bytes=None, rotate_daily=True, clock=lambda: next(timestamps))

    for tag in ("d1-a", "d1-b", "d2-a", "d3-a"):
        _append(ledger, tag)

    rotated = ledger.rotated_paths()
    assert [p.name for p in rotated] == [
        "audit.2026-12-20.000001.jsonl",
        "audit.2026-12-21.000002.jsonl",
    ]
    ok, msg = ledger.verify_chain()
    assert ok is True, msg
    assert [e.seq for e in ledger.read_entries()] == [1, 2, 3, 4]


def test_tampered_or_missing_rotated_segment_breaks_chain_and_blocks_append(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    ledger = AuditLedger(path, max_bytes=450, rotate_daily=False)
    for idx in range(1, 5):
        _append(ledger, f"seg-{idx}")

    first_archive = ledger.rotated_paths()[0]
    original_bytes = first_archive.read_bytes()

    # 1. Tampering inside a rotated archive breaks chain verification.
    first_archive.write_text(
        first_archive.read_text(encoding="utf-8").replace('"allow"', '"tampered"'),
        encoding="utf-8",
    )
    ok_tampered, msg_tampered = ledger.verify_chain()
    assert ok_tampered is False
    assert "entry_hash_mismatch_line_1" in msg_tampered

    # 2. Deleting a rotated archive creates a sequence/chain gap and blocks appends.
    first_archive.write_bytes(original_bytes)
    assert ledger.verify_chain()[0] is True
    first_archive.unlink()
    ok_deleted, msg_deleted = ledger.verify_chain()
    assert ok_deleted is False
    assert msg_deleted.startswith("sequence_mismatch_line_1")
    with pytest.raises(LedgerCorruptError):
        _append(ledger, "after-deleted-archive")


def test_concurrent_thread_appends_with_rotation_keep_chain_valid(tmp_path: pathlib.Path) -> None:
    path = tmp_path / "audit.jsonl"
    threads_n, per_thread = 6, 15
    errors: list[BaseException] = []
    start = threading.Barrier(threads_n)

    def worker(worker_id: int) -> None:
        ledger = AuditLedger(path, max_bytes=700, rotate_daily=False)
        start.wait()
        try:
            for i in range(per_thread):
                _append(ledger, f"rot-t{worker_id}-{i}")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(threads_n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    ledger = AuditLedger(path, max_bytes=700, rotate_daily=False)
    assert len(ledger.rotated_paths()) >= 20
    ok, msg = ledger.verify_chain()
    assert ok is True, msg
    assert [e.seq for e in ledger.read_entries()] == list(range(1, threads_n * per_thread + 1))
