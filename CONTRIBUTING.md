# Contributing to OPD Saathi Open Safety Layer

Thank you for contributing to `opd-saathi-gate`, an MIT-licensed Digital Public Good maintained by **Headonpro Concepts Private Limited**.

## Scope of This Repository
This repository strictly covers the open clinic voice safety layer:
- Consent verification and single-use human-approval gating (`opd_saathi_gate/consent.py`, `opd_saathi_gate/policy_gate.py`)
- Hash-chained tamper-evident decision logging (`opd_saathi_gate/audit_ledger.py`, `opd_saathi_gate/event_log.py`)
- Written Hindi, Hinglish, and English safety evaluation sentences (`testset/hindi_hinglish_english_safety.json`)

## Development Setup
Requirements: Python 3.11+ (standard library only at runtime; `pytest` for tests).

```bash
python3 -m pytest -q
```

## Pull Request Checklist
1. Open an issue first for substantial changes or new multilingual safety test categories.
2. Keep runtime dependencies zero-external (Python standard library only).
3. Include unit tests for any new gate logic, token validation, or ledger behavior.
4. **Strict privacy rule:** Never commit real patient data, caller audio recordings, clinic PII, or API keys. Written safety test phrases must be synthetic or anonymized.
5. By submitting a pull request, you agree that your contribution is licensed under the repository's [MIT License](LICENSE).
