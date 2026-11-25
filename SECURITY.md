# Security Policy

AEGIS is a local, single-file terminal cryptography application. This covers supported
versions, vulnerability reporting, and the threat model.

## Supported versions

| Version | Supported           |
| ------- | ------------------- |
| 1.x     | Yes, security fixes |
| < 1.0   | No                  |

Only the latest 1.x release receives fixes. There are no LTS branches and no backports.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab and
choose **Report a vulnerability**, which creates a private advisory only the maintainer
can see.

Do **not** open a public issue for a security problem, and do **not** publish
proof-of-concept exploit code before a fix is released.

Please include:

- Affected version from `aegis --version`, plus OS, Python, and `cryptography` versions.
- A minimal reproduction: exact commands, the smallest triggering input, and expected behavior.
- Your impact assessment: what an attacker needs (local access, a crafted file, a specific
  configuration) and what they gain.

Expectations: this is a single-maintainer hobby project. Response is best-effort, with no
bug bounty, no service-level agreement, and no guarantee that a report will be fixed.
Coordinated disclosure is expected: allow reasonable time to investigate and ship a fix
before publishing details. Public credit in the release notes is offered if you want it,
and withheld if you prefer.

## Scope and threat model

Intended to protect against:

- Disclosure of data at rest, when the vault password is strong and unknown to the attacker.
- Undetected modification of ciphertexts and signatures, since all encrypted payloads and
  signatures are authenticated.
- Network-borne attackers: the application is fully offline, with no network calls.
- Cross-purpose key reuse: vault, wrapping, data-encryption, and signing keys are separated,
  and each key generation has a defined role.

Explicitly not protected against:

- A compromised operating system, malware running with the user's privileges, or a keylogger
  capturing the vault password.
- Memory forensics, process inspection while the application runs, or a malicious local
  administrator who bypasses the Startup Gate.
- Coercion or duress: there is no deniable or hidden volume.
- Side channels such as timing, cache, or power analysis, and supply-chain attacks on PyPI
  packages or the build toolchain.
- Loss of both the vault file and its password, or of data never backed up.

## Hardening recommendations for users

- Use a long, unique vault password that is not reused anywhere else.
- Keep an offline backup of `owner.vault` and periodically test that the restore works.
- Keep the vault out of cloud sync folders where possible.
- Verify release checksums before running a downloaded build, and prefer running from a
  trusted checkout.
- Rotate to a new key generation after any suspected exposure of a key or the vault
  password. Retired generations stay readable, so rotate deliberately.
- Treat the audit log as metadata: it holds timestamps, owner identifiers, and platform
  details, never secrets, but it is still sensitive.

## Cryptographic review status

This project has **not** been independently audited. It has no FIPS 140 validation and no
CMVP certificate, and must not be presented as compliant with either. Review so far is
internal and static only, documented in
[`docs/internal-security-review.md`](docs/internal-security-review.md).

The implementation was written with heavy AI assistance. Treat the cryptography as
unproven until cryptographers have reviewed it. Reviewers are explicitly invited: open an
issue about the area you want to examine, or use private reporting for sensitive findings.

## Out of scope

Not treated as vulnerabilities:

- Anything requiring local administrator or root access, physical access, or an
  already-compromised host, plus social engineering of the user or the maintainer.
- Reports restating a documented limitation above, such as the absence of forward secrecy,
  the lack of per-device revocation, or the absence of memory zeroization in Python.
- Missing hardening with no demonstrated impact on the stated threat model.
