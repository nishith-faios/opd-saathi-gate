"""Refuse an action unless the payload carries an explicit, boolean consent record."""

from __future__ import annotations

from typing import Any, Mapping

from opd_saathi_gate.policy_gate import GateDecision, PolicyGate


def evaluate_with_consent(gate: PolicyGate, *, action: str, payload: Mapping[str, Any], **kwargs: Any) -> GateDecision:
    """Check consent first, so a refused call never uses up an approval token."""
    if not isinstance(payload, Mapping) or payload.get("consent_recorded") is not True:
        return PolicyGate._deny(
            action,
            "consent_missing",
            "Explicit caller consent is required before personal data is recorded.",
            ("consent_missing",),
        )
    return gate.evaluate(action=action, payload=payload, **kwargs)
