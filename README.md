# OPD Saathi open safety layer

Three parts for checking a clinic voice system before it acts. MIT licence. Python 3, standard library only, macOS or Linux.

| Part | File |
|---|---|
| Consent check and single-use human approval | `opd_saathi_gate/consent.py`, `opd_saathi_gate/policy_gate.py` |
| Hash-chained decision log | `opd_saathi_gate/audit_ledger.py` |
| Written Hindi, Hinglish and English safety sentences | `testset/hindi_hinglish_english_safety.json` |

Run the tests (needs pytest): `python3 -m pytest -q`

Limits:

- The test set is written text. It holds no recordings and does not measure speech recognition.
- The log shows when a past entry was edited. It cannot show that someone rewrote the whole file or cut off the newest entries, so keep a copy of the latest hash elsewhere.
- No call handling, speech or emergency-phrase detection is included.
- This software gives no medical advice. The code was written with AI assistance.
