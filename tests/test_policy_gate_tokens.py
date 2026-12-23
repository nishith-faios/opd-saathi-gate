"""Attack tests for payload-bound, single-use approval tokens and the fail-closed PolicyGate."""

from __future__ import annotations

import dataclasses
import json
import logging
import pathlib
import threading

import pytest

from opd_saathi_gate.policy_gate import (
    MAX_APPROVAL_TTL_SECONDS,
    ApprovalConfigError,
    ApprovalToken,
    ConsumedTokenStore,
    InMemoryConsumedTokenStore,
    PolicyGate,
    SchemaRule,
    canonical_payload_hash,
)

SECRET = "kernel-hmac-secret-0001"
RULE = SchemaRule(required_fields=("id", "amount"), field_types={"id": str, "amount": int})
PAYLOAD = {"id": "g1", "amount": 5000}
NOW = 1_000_000


def _gate(tmp_path: pathlib.Path, name: str = "consumed.json") -> PolicyGate:
    return PolicyGate(approval_secret=SECRET, consumed_token_store=ConsumedTokenStore(tmp_path / name))


def _token(token_id: str = "tok-1", **overrides: object) -> ApprovalToken:
    kwargs: dict[str, object] = dict(
        token_id=token_id, scope="disburse_grant", payload=PAYLOAD, secret=SECRET, ttl_seconds=300, now_epoch=NOW
    )
    kwargs.update(overrides)
    return ApprovalToken.issue(**kwargs)  # type: ignore[arg-type]


def _evaluate(gate: PolicyGate, token: ApprovalToken | None, payload: dict = PAYLOAD, now: int = NOW + 10, action: str = "disburse_grant"):
    return gate.evaluate(
        action=action, payload=payload, schema=RULE, require_approval=True, approval_token=token, now_epoch=now
    )


def test_valid_token_allows_once(tmp_path: pathlib.Path) -> None:
    decision = _evaluate(_gate(tmp_path), _token())
    assert decision.allowed is True
    assert decision.reason_code == "allow"


def test_missing_token_fails_closed(tmp_path: pathlib.Path) -> None:
    decision = _evaluate(_gate(tmp_path), None)
    assert decision.allowed is False
    assert decision.reason_code == "approval_required"


def test_token_is_payload_bound_and_rejects_a_different_payload(tmp_path: pathlib.Path) -> None:
    gate = _gate(tmp_path)
    token = _token()
    swapped = _evaluate(gate, token, payload={"id": "g1", "amount": 9_000_000})
    assert swapped.allowed is False
    assert swapped.reason_code == "approval_payload_mismatch"


def test_payload_bound_hash_is_key_order_independent() -> None:
    assert canonical_payload_hash({"a": 1, "b": 2}) == canonical_payload_hash({"b": 2, "a": 1})
    assert canonical_payload_hash({"a": 1, "b": 2}) != canonical_payload_hash({"a": 1, "b": 3})


def test_failed_payload_bound_check_does_not_burn_the_token(tmp_path: pathlib.Path) -> None:
    gate = _gate(tmp_path)
    token = _token()
    assert _evaluate(gate, token, payload={"id": "g1", "amount": 1}).allowed is False
    assert _evaluate(gate, token).allowed is True


def test_token_replay_is_rejected_on_second_use(tmp_path: pathlib.Path) -> None:
    gate = _gate(tmp_path)
    token = _token()
    assert _evaluate(gate, token).allowed is True
    replay = _evaluate(gate, token, now=NOW + 20)
    assert replay.allowed is False
    assert replay.reason_code == "approval_token_replayed"


def test_token_replay_is_rejected_across_gate_instances_sharing_the_store(tmp_path: pathlib.Path) -> None:
    token = _token()
    assert _evaluate(_gate(tmp_path), token).allowed is True
    # A new gate object (for example after a process restart) must still remember the token.
    replay = _evaluate(_gate(tmp_path), token)
    assert replay.allowed is False
    assert replay.reason_code == "approval_token_replayed"


def test_token_replay_under_concurrency_exactly_one_wins(tmp_path: pathlib.Path) -> None:
    token = _token()
    threads_n = 16
    results: list[str] = []
    lock = threading.Lock()
    start = threading.Barrier(threads_n)

    def worker() -> None:
        gate = _gate(tmp_path)
        start.wait()
        decision = _evaluate(gate, token)
        with lock:
            results.append(decision.reason_code)

    threads = [threading.Thread(target=worker) for _ in range(threads_n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count("allow") == 1
    assert results.count("approval_token_replayed") == threads_n - 1


@pytest.mark.parametrize(
    "field,value",
    [
        ("token_id", "tok-forged"),
        ("scope", "other_action"),
        ("payload_hash", "0" * 64),
        ("issued_at_epoch", NOW - 1),
        ("expires_at_epoch", NOW + 100_000),
        ("signature", "f" * 64),
    ],
)
def test_tampered_token_field_breaks_the_signature(tmp_path: pathlib.Path, field: str, value: object) -> None:
    forged = dataclasses.replace(_token(), **{field: value})
    decision = _evaluate(_gate(tmp_path), forged, action="other_action" if field == "scope" else "disburse_grant")
    assert decision.allowed is False
    assert decision.reason_code == "approval_signature_invalid"


def test_token_signed_with_another_secret_is_rejected(tmp_path: pathlib.Path) -> None:
    decision = _evaluate(_gate(tmp_path), _token(secret="attacker-chosen-secret-0001"))
    assert decision.allowed is False
    assert decision.reason_code == "approval_signature_invalid"


def test_scope_mismatch_expired_and_future_tokens_are_rejected(tmp_path: pathlib.Path) -> None:
    gate = _gate(tmp_path)
    assert _evaluate(gate, _token("tok-scope"), action="other_action").reason_code == "approval_scope_mismatch"
    assert _evaluate(gate, _token("tok-exp"), now=NOW + 301).reason_code == "approval_token_expired"
    assert _evaluate(gate, _token("tok-fut"), now=NOW - 3600).reason_code == "approval_token_future_timestamp"


def test_ttl_is_clamped_and_over_long_tokens_are_rejected(tmp_path: pathlib.Path) -> None:
    clamped = _token(ttl_seconds=10 * 24 * 3600)
    assert clamped.expires_at_epoch - clamped.issued_at_epoch == MAX_APPROVAL_TTL_SECONDS == 900

    payload_hash = canonical_payload_hash(PAYLOAD)
    long_expiry = NOW + 86_400
    hand_signed = ApprovalToken(
        token_id="tok-long",
        scope="disburse_grant",
        payload_hash=payload_hash,
        issued_at_epoch=NOW,
        expires_at_epoch=long_expiry,
        signature=ApprovalToken._sign(
            token_id="tok-long",
            scope="disburse_grant",
            payload_hash=payload_hash,
            issued=NOW,
            expires=long_expiry,
            secret=SECRET,
        ),
    )
    decision = _evaluate(_gate(tmp_path), hand_signed)
    assert decision.allowed is False
    assert decision.reason_code == "approval_token_ttl_too_long"


def test_issue_refuses_short_or_empty_secret_and_bad_payload() -> None:
    with pytest.raises(ApprovalConfigError):
        _token(secret="")
    with pytest.raises(ApprovalConfigError):
        _token(secret="short")
    with pytest.raises(ApprovalConfigError):
        _token(payload={"amount": float("nan")})
    with pytest.raises(ApprovalConfigError):
        _token(token_id="")


def test_schema_required_gate_denies_when_no_schema_is_passed(tmp_path: pathlib.Path) -> None:
    decision = _gate(tmp_path).evaluate(action="sync", payload={"id": "x"})
    assert decision.allowed is False
    assert decision.reason_code == "schema_required"
    assert "schema_required" in decision.violations


def test_non_mapping_payload_is_denied(tmp_path: pathlib.Path) -> None:
    decision = _gate(tmp_path).evaluate(action="sync", payload=["not", "a", "mapping"], schema=RULE)  # type: ignore[arg-type]
    assert decision.allowed is False
    assert "payload_not_mapping" in decision.violations


def test_gate_without_secret_denies_approval(tmp_path: pathlib.Path) -> None:
    gate = PolicyGate(consumed_token_store=ConsumedTokenStore(tmp_path / "c.json"))
    assert gate.approval_configured is False
    decision = _evaluate(gate, _token())
    assert decision.allowed is False
    assert decision.reason_code == "approval_secret_unconfigured"


def test_gate_without_store_denies_approval() -> None:
    gate = PolicyGate(approval_secret=SECRET)
    assert gate.approval_configured is False
    decision = _evaluate(gate, _token())
    assert decision.allowed is False
    assert decision.reason_code == "approval_store_unconfigured"


def test_non_token_object_is_rejected(tmp_path: pathlib.Path) -> None:
    decision = _evaluate(_gate(tmp_path), {"token_id": "tok-1"})  # type: ignore[arg-type]
    assert decision.allowed is False
    assert decision.reason_code == "approval_token_malformed"


@pytest.mark.parametrize("garbage", ["{not json", "[]", '{"version": 1, "consumed": {"tok-1": "soon"}}'])
def test_corrupt_consumed_store_fails_closed_and_is_not_overwritten(tmp_path: pathlib.Path, garbage: str) -> None:
    store_path = tmp_path / "consumed.json"
    store_path.write_text(garbage, encoding="utf-8")
    decision = _evaluate(_gate(tmp_path), _token())
    assert decision.allowed is False
    assert decision.reason_code == "approval_store_unavailable"
    assert store_path.read_text(encoding="utf-8") == garbage


def test_in_memory_store_is_single_use() -> None:
    gate = PolicyGate(approval_secret=SECRET, consumed_token_store=InMemoryConsumedTokenStore())
    token = _token()
    assert _evaluate(gate, token).allowed is True
    assert _evaluate(gate, token).reason_code == "approval_token_replayed"


def test_denial_emits_one_structured_log_line(tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="opd_saathi_gate.policy_gate"):
        _evaluate(_gate(tmp_path), None)
    events = [json.loads(r.getMessage()) for r in caplog.records if r.name == "opd_saathi_gate.policy_gate"]
    assert any(e["event"] == "policy_gate_denied" and e["reason"] == "approval_required" for e in events)
