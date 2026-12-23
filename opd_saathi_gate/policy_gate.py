"""Deterministic pre-execution policy gate: schema validation, entity firewall, and approval tokens.

Approval tokens are HMAC-SHA256 signed over the token id, the action scope, the
SHA-256 hash of the canonical payload, and the issue/expiry times, so a token
approves exactly one payload for exactly one action. A consumed-token store
makes every token single-use inside its TTL. Every check fails closed and emits
a structured log line.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import logging
import os
import pathlib
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence

from opd_saathi_gate.event_log import log_event

_LOG = "opd_saathi_gate.policy_gate"

MIN_APPROVAL_SECRET_LENGTH = 16
MAX_APPROVAL_TTL_SECONDS = 900
_FUTURE_SKEW_SECONDS = 60
_TOKEN_SIGNING_VERSION = "opd-saathi-approval-v1"


class ApprovalConfigError(ValueError):
    """Raised when an approval token is issued with an unusable secret or payload."""


class ApprovalStoreError(RuntimeError):
    """Raised when the consumed-token store cannot be read or written (gate must deny)."""


def canonical_payload_hash(payload: Mapping[str, Any]) -> str:
    """SHA-256 of the strict canonical JSON form of ``payload``.

    Strict means: sorted keys, compact separators, no NaN/Infinity, and no
    fallback stringification. A payload that is not plain JSON raises
    ``TypeError``/``ValueError`` so it can never be approved by accident.
    """
    if not isinstance(payload, Mapping):
        raise TypeError("payload_not_mapping")
    text = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class SchemaRule:
    """Declarative schema constraint for an action payload."""

    required_fields: tuple[str, ...] = ()
    field_types: Mapping[str, type | tuple[type, ...]] = field(default_factory=dict)
    allowed_values: Mapping[str, tuple[Any, ...]] = field(default_factory=dict)
    max_payload_bytes: int = 65_536


@dataclass(frozen=True)
class ApprovalToken:
    """HMAC-signed, payload-bound, single-use human-approval token for gated actions."""

    token_id: str
    scope: str
    payload_hash: str
    issued_at_epoch: int
    expires_at_epoch: int
    signature: str

    @classmethod
    def issue(
        cls,
        *,
        token_id: str,
        scope: str,
        payload: Mapping[str, Any],
        secret: str,
        ttl_seconds: int = MAX_APPROVAL_TTL_SECONDS,
        now_epoch: int | None = None,
    ) -> "ApprovalToken":
        if not isinstance(secret, str) or len(secret) < MIN_APPROVAL_SECRET_LENGTH:
            raise ApprovalConfigError(
                f"approval secret must be at least {MIN_APPROVAL_SECRET_LENGTH} characters"
            )
        if not token_id or not scope:
            raise ApprovalConfigError("token_id and scope are required")
        try:
            payload_hash = canonical_payload_hash(payload)
        except (TypeError, ValueError) as exc:
            raise ApprovalConfigError(f"payload is not canonical JSON: {exc}") from exc

        now = int(time.time()) if now_epoch is None else int(now_epoch)
        ttl = min(MAX_APPROVAL_TTL_SECONDS, max(1, int(ttl_seconds)))
        expires = now + ttl
        sig = cls._sign(
            token_id=token_id,
            scope=scope,
            payload_hash=payload_hash,
            issued=now,
            expires=expires,
            secret=secret,
        )
        return cls(
            token_id=token_id,
            scope=scope,
            payload_hash=payload_hash,
            issued_at_epoch=now,
            expires_at_epoch=expires,
            signature=sig,
        )

    @staticmethod
    def _sign(
        *,
        token_id: str,
        scope: str,
        payload_hash: str,
        issued: int,
        expires: int,
        secret: str,
    ) -> str:
        # JSON array framing: no delimiter can be smuggled inside token_id or scope.
        msg = json.dumps(
            [_TOKEN_SIGNING_VERSION, token_id, scope, payload_hash, issued, expires],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()

    def verify(
        self,
        *,
        expected_scope: str,
        payload: Mapping[str, Any],
        secret: str,
        now_epoch: int | None = None,
    ) -> tuple[bool, str]:
        if (
            not isinstance(secret, str)
            or not secret
            or not isinstance(self.token_id, str)
            or not self.token_id
            or not isinstance(self.scope, str)
            or not isinstance(self.signature, str)
            or not self.signature
            or not isinstance(self.payload_hash, str)
            or not self.payload_hash
            or type(self.issued_at_epoch) is not int
            or type(self.expires_at_epoch) is not int
        ):
            return False, "approval_token_malformed"

        expected_sig = self._sign(
            token_id=self.token_id,
            scope=self.scope,
            payload_hash=self.payload_hash,
            issued=self.issued_at_epoch,
            expires=self.expires_at_epoch,
            secret=secret,
        )
        if not hmac.compare_digest(self.signature.encode("utf-8"), expected_sig.encode("utf-8")):
            return False, "approval_signature_invalid"

        if self.scope != expected_scope:
            return False, "approval_scope_mismatch"

        try:
            actual_hash = canonical_payload_hash(payload)
        except (TypeError, ValueError):
            return False, "approval_payload_unhashable"
        if not hmac.compare_digest(self.payload_hash.encode("utf-8"), actual_hash.encode("utf-8")):
            return False, "approval_payload_mismatch"

        if self.expires_at_epoch <= self.issued_at_epoch:
            return False, "approval_token_malformed"
        if self.expires_at_epoch - self.issued_at_epoch > MAX_APPROVAL_TTL_SECONDS:
            return False, "approval_token_ttl_too_long"

        now = int(time.time()) if now_epoch is None else int(now_epoch)
        if now > self.expires_at_epoch:
            return False, "approval_token_expired"
        if self.issued_at_epoch > now + _FUTURE_SKEW_SECONDS:
            return False, "approval_token_future_timestamp"
        return True, "ok"


class ConsumedTokenRegistry(Protocol):
    """Single-use registry: ``consume`` returns True exactly once per token id."""

    def consume(self, token_id: str, *, expires_at_epoch: int, now_epoch: int) -> bool: ...


class InMemoryConsumedTokenStore:
    """Single-process, NON-DURABLE consumed-token registry.

    Replay protection is lost on restart and is not shared across processes.
    Use ``ConsumedTokenStore`` (file-backed) for any real deployment.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._consumed: dict[str, int] = {}

    def consume(self, token_id: str, *, expires_at_epoch: int, now_epoch: int) -> bool:
        with self._lock:
            for key in [k for k, exp in self._consumed.items() if exp + _FUTURE_SKEW_SECONDS < now_epoch]:
                del self._consumed[key]
            if token_id in self._consumed:
                return False
            self._consumed[token_id] = int(expires_at_epoch)
            return True


class ConsumedTokenStore:
    """Durable file-backed consumed-token registry, safe across threads and processes.

    Each ``consume`` holds an exclusive ``flock`` on a sidecar lock file, reads the
    JSON state, and writes it back with temp-file + fsync + atomic replace. A
    corrupt or unreadable store raises ``ApprovalStoreError`` so the gate denies.
    """

    def __init__(self, path: pathlib.Path | str) -> None:
        self.path = pathlib.Path(path)
        self._lock_path = self.path.with_name(self.path.name + ".lock")

    def _read_state(self) -> dict[str, int]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ApprovalStoreError(f"consumed_token_store_unreadable:{type(exc).__name__}") from exc
        consumed = data.get("consumed") if isinstance(data, dict) else None
        if not isinstance(consumed, dict) or not all(
            isinstance(k, str) and type(v) is int for k, v in consumed.items()
        ):
            raise ApprovalStoreError("consumed_token_store_bad_shape")
        return dict(consumed)

    def consume(self, token_id: str, *, expires_at_epoch: int, now_epoch: int) -> bool:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock_path.open("a+", encoding="utf-8") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    consumed = self._read_state()
                    if token_id in consumed:
                        return False
                    live = {
                        k: exp for k, exp in consumed.items() if exp + _FUTURE_SKEW_SECONDS >= now_epoch
                    }
                    live[token_id] = int(expires_at_epoch)
                    tmp_path = self.path.with_name(f"{self.path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
                    with tmp_path.open("w", encoding="utf-8") as tmp_fh:
                        json.dump({"version": 1, "consumed": live}, tmp_fh, sort_keys=True)
                        tmp_fh.flush()
                        os.fsync(tmp_fh.fileno())
                    os.replace(tmp_path, self.path)
                    return True
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
        except OSError as exc:
            raise ApprovalStoreError(f"consumed_token_store_io_error:{type(exc).__name__}") from exc


@dataclass(frozen=True)
class GateDecision:
    """Result of a deterministic pre-execution policy check."""

    allowed: bool
    reason_code: str
    message: str
    violations: tuple[str, ...] = ()


_DEFAULT_FIREWALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_secret", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{24,}\b")),
    ("generic_secret_kv", re.compile(r"(?i)\b(?:api_key|secret_key|password|auth_token)\s*[:=]\s*['\"]?[A-Za-z0-9._\-]{12,}")),
)


class PolicyGate:
    """Fail-closed pre-execution gate combining schema, entity firewall, and approval checks."""

    def __init__(
        self,
        *,
        approval_secret: str = "",
        blocked_entities: Sequence[str] = (),
        extra_patterns: Sequence[tuple[str, re.Pattern[str]]] = (),
        consumed_token_store: ConsumedTokenRegistry | None = None,
    ) -> None:
        self._approval_secret = approval_secret if isinstance(approval_secret, str) else ""
        self._blocked_entities = tuple(e.strip().lower() for e in blocked_entities if e and e.strip())
        self._patterns = _DEFAULT_FIREWALL_PATTERNS + tuple(extra_patterns)
        self._consumed_token_store = consumed_token_store

    @property
    def approval_configured(self) -> bool:
        """True only when both a strong secret and a single-use store are wired."""
        return (
            len(self._approval_secret) >= MIN_APPROVAL_SECRET_LENGTH
            and self._consumed_token_store is not None
        )

    def validate_schema(self, payload: Mapping[str, Any], rule: SchemaRule) -> list[str]:
        violations: list[str] = []
        if not isinstance(payload, Mapping):
            return ["payload_not_mapping"]

        encoded_size = len(json.dumps(payload, default=str, ensure_ascii=False).encode("utf-8"))
        if encoded_size > rule.max_payload_bytes:
            violations.append(f"payload_exceeds_max_bytes:{encoded_size}>{rule.max_payload_bytes}")

        for req in rule.required_fields:
            if req not in payload or payload[req] is None or payload[req] == "":
                violations.append(f"missing_required_field:{req}")

        for field_name, expected_type in rule.field_types.items():
            if field_name in payload and payload[field_name] is not None:
                if not isinstance(payload[field_name], expected_type):
                    violations.append(f"invalid_field_type:{field_name}")

        for field_name, allowed in rule.allowed_values.items():
            if field_name in payload and payload[field_name] not in allowed:
                violations.append(f"disallowed_field_value:{field_name}")

        return violations

    def scan_entity_firewall(self, payload: Mapping[str, Any]) -> list[str]:
        serialized = json.dumps(payload, default=str, ensure_ascii=False)
        lowered = serialized.lower()
        hits: list[str] = []

        for entity in self._blocked_entities:
            if entity in lowered:
                hits.append(f"blocked_entity:{entity}")

        for label, pattern in self._patterns:
            if pattern.search(serialized):
                hits.append(f"firewall_pattern:{label}")

        return hits

    @staticmethod
    def _deny(action: str, reason_code: str, message: str, violations: Sequence[str]) -> GateDecision:
        log_event(
            _LOG,
            logging.WARNING,
            "policy_gate_denied",
            action=action,
            reason=reason_code,
            violations=list(violations),
        )
        return GateDecision(
            allowed=False,
            reason_code=reason_code,
            message=message,
            violations=tuple(violations),
        )

    def evaluate(
        self,
        *,
        action: str,
        payload: Mapping[str, Any],
        schema: SchemaRule | None = None,
        require_approval: bool = False,
        approval_token: ApprovalToken | None = None,
        now_epoch: int | None = None,
    ) -> GateDecision:
        """Evaluate one action. Anything missing, unknown, or unverifiable is a denial."""
        if not isinstance(payload, Mapping):
            return self._deny(
                action,
                "policy_violation",
                f"Blocked action '{action}': payload is not a mapping.",
                ("payload_not_mapping",),
            )

        violations: list[str] = []
        if schema is None:
            violations.append("schema_required")
        else:
            violations.extend(self.validate_schema(payload, schema))

        violations.extend(self.scan_entity_firewall(payload))

        if schema is None:
            return self._deny(
                action,
                "schema_required",
                f"Blocked action '{action}': no schema supplied; the gate never evaluates unschematised payloads.",
                violations,
            )

        if violations:
            return self._deny(
                action,
                "policy_violation",
                f"Blocked action '{action}' due to {len(violations)} policy violation(s).",
                violations,
            )

        if require_approval:
            if approval_token is None:
                return self._deny(
                    action,
                    "approval_required",
                    f"Action '{action}' requires a valid human-approval token.",
                    ("missing_approval_token",),
                )
            if not isinstance(approval_token, ApprovalToken):
                return self._deny(
                    action,
                    "approval_token_malformed",
                    f"Approval token rejected for '{action}': approval_token_malformed.",
                    ("approval_token_malformed",),
                )
            if len(self._approval_secret) < MIN_APPROVAL_SECRET_LENGTH:
                return self._deny(
                    action,
                    "approval_secret_unconfigured",
                    f"Action '{action}' cannot be approved: no approval secret is configured.",
                    ("approval_secret_unconfigured",),
                )
            if self._consumed_token_store is None:
                return self._deny(
                    action,
                    "approval_store_unconfigured",
                    f"Action '{action}' cannot be approved: no single-use token store is configured.",
                    ("approval_store_unconfigured",),
                )

            now = int(time.time()) if now_epoch is None else int(now_epoch)
            ok, reason = approval_token.verify(
                expected_scope=action,
                payload=payload,
                secret=self._approval_secret,
                now_epoch=now,
            )
            if not ok:
                return self._deny(
                    action,
                    reason,
                    f"Approval token rejected for '{action}': {reason}.",
                    (reason,),
                )

            # Consume last: a token is burned only by a request that passed every other check.
            try:
                first_use = self._consumed_token_store.consume(
                    approval_token.token_id,
                    expires_at_epoch=approval_token.expires_at_epoch,
                    now_epoch=now,
                )
            except ApprovalStoreError as exc:
                log_event(
                    _LOG,
                    logging.ERROR,
                    "consumed_token_store_failure",
                    action=action,
                    detail=str(exc)[:200],
                )
                return self._deny(
                    action,
                    "approval_store_unavailable",
                    f"Action '{action}' denied: single-use token store is unavailable.",
                    ("approval_store_unavailable",),
                )
            if not first_use:
                return self._deny(
                    action,
                    "approval_token_replayed",
                    f"Approval token rejected for '{action}': token was already used.",
                    ("approval_token_replayed",),
                )

        return GateDecision(
            allowed=True,
            reason_code="allow",
            message=f"Action '{action}' passed deterministic policy gate.",
        )
