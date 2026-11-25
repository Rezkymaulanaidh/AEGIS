# Contributing to AEGIS

Thanks for taking a look. AEGIS is a small, single-file terminal cryptography application,
and it is honest about its maturity: it was built with heavy AI assistance, it has not been
independently audited, and it is maintained by one person on a best-effort basis.
Contributions are welcome, but expect review to be careful and sometimes slow, especially for
anything touching cryptography.

## Ways to contribute

- **Bug reports.** The most useful contribution. Include the version from `aegis --version`,
  your OS, Python and `cryptography` versions, and the smallest reproduction you can find.
- **Documentation.** Corrections, clearer wording, and worked examples. Both the
  README and the in-app tutorial benefit from a second pair of eyes.
- **Platform testing.** Windows and macOS are less exercised than Linux.
  Reporting what works and what does not is valuable, even without a fix.
- **Code review of crypto paths.** Read the vault, envelope, and signature code
  and say where the reasoning is thin.
- **Translations of the in-app tutorial.** Keep the technical meaning exact;
  prefer a reviewed translation over a fast one.

## Development setup

```
git clone https://github.com/Rezkymaulanaidh/AEGIS-Encryption-And-Decryption.git
cd AEGIS-Encryption-And-Decryption
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python aegis.py --self-test
python -m pytest -q
```

The test suite takes roughly 5-6 minutes, mostly due to Argon2id key derivation.
Run it before opening a pull request, and let it finish.

## Before you open a pull request

- One logical change per pull request. Split unrelated fixes.
- Add or update tests for any behavior change.
- Do not weaken KDF or algorithm parameters. Argon2id cost, key sizes, and cipher
  choices are not tuning knobs.
- Do not add dependencies without discussing it first in an issue.
- Keep the application single-file and offline: no network calls, no telemetry,
  no auto-update, no remote configuration.

## Code style

- Match the style of the surrounding code rather than imposing a new one.
- Four-space indentation, no tabs.
- Avoid reformatting-only diffs; they bury the real change.
- Run `ruff` with the `F` and `E9` rule sets, and `bandit` for security linting.

## Security-sensitive changes

Changes to key derivation, key handling, encryption, signatures, file-format parsing, or
output writing need a threat-model rationale in the pull request: which attack or failure the
change addresses, what it does not address, and why the new behavior is at least as safe as
the old. If unsure whether a change is security-sensitive, assume it is.

For vulnerabilities, do not open a pull request or a public issue. Follow
[`SECURITY.md`](SECURITY.md) and use private reporting.

## Commit messages

Use the imperative mood and scope the subject to the area touched:

```
vault: reject duplicate key generation ids
envelope: bound chunk count before allocation
docs: clarify restore procedure for owner.vault
```

Keep the subject near 72 characters and put the reasoning in the body.

## License

AEGIS is licensed under AGPL-3.0-or-later. By submitting a pull request you
confirm that you wrote the code, or that it is under a compatible license, and
you agree to license your contribution under AGPL-3.0-or-later.
