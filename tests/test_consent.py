from opd_saathi_gate.consent import evaluate_with_consent
from opd_saathi_gate.policy_gate import PolicyGate, SchemaRule

RULE = SchemaRule(required_fields=("slot",))


def run(payload):
    return evaluate_with_consent(PolicyGate(), action="book", payload=payload, schema=RULE)


def test_no_consent_is_refused():
    for value in (None, False, "true", 1):
        assert run({"slot": "11:00", "consent_recorded": value}).reason_code == "consent_missing"
    assert run({"slot": "11:00"}).allowed is False


def test_explicit_consent_reaches_the_gate():
    assert run({"slot": "11:00", "consent_recorded": True}).allowed is True
