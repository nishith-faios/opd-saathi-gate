# Security Policy

## Supported Versions
Security fixes are applied to the latest tagged release on the `main` branch.

## Reporting a Vulnerability
Please **do not** report security vulnerabilities through public GitHub issues.

Instead, email **nishith@headonpro.com** with:
- A clear description of the vulnerability and affected file(s)
- Minimal reproduction steps or a failing test case
- Potential impact on consent verification, single-use token gating, or audit ledger integrity

We aim to acknowledge reports within **48 hours** and coordinate a fix and disclosure timeline with you.

## Security Scope Notes
- `opd_saathi_gate` provides deterministic consent checks, single-use human-approval gates, and a local hash-chained audit ledger.
- Because a local hash chain detects modification of past entries but cannot prevent full-file replacement or truncation on its own, operators should periodically anchor the latest ledger hash externally.
- This package does not handle telephony transport, speech recognition, or clinical diagnosis.
