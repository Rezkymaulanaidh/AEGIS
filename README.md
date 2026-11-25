# AEGIS

**Encryption And Decryption** — a single-file, fully offline terminal cryptography app for Python 3.11+.

[![CI](https://github.com/Rezkymaulanaidh/AEGIS-Encryption-And-Decryption/actions/workflows/ci.yml/badge.svg)](https://github.com/Rezkymaulanaidh/AEGIS-Encryption-And-Decryption/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](#installation)

> ### Honest disclosure
>
> This project was built through **vibe coding** — heavy AI assistance, iterated conversationally, with a human directing and reviewing. The author is **not a cryptography engineer** and does not claim to be one.
>
> The code has **not been independently audited** and has **not been penetration-tested**. It is **not FIPS-validated** and holds no certification of any kind. It should **not** be used for life-critical, legally critical, or high-value production secrets.
>
> It is suitable for learning, experimentation, and limited personal use — and even then, only **after you have verified a backup and a restore**.
>
> If you find something wrong, say so. Issues and scrutiny are genuinely welcome.

---

## What it does

- Encrypts and decrypts text and files with envelope encryption (AES-256-GCM payloads, RSA-4096-wrapped keys, ECDSA P-521 signatures).
- Streams large files in 1 MiB authenticated chunks without buffering the whole file in memory.
- Creates and verifies detached signatures over text and files.
- Hashes text and files with SHA3-512/256, SHA-512/256, BLAKE2b/s, and SHAKE-256.
- Splits secrets with Shamir Secret Sharing over GF(2^8).
- Analyzes password strength and generates cryptographically secure random values.
- Records a metadata-only audit trail (JSONL) with no secrets in it.
- Reads older AEGIS formats in a read-only legacy mode.
- Ships an 8-page in-app tutorial, so the app explains itself without a browser.

Everything runs locally. No network calls, no telemetry, no cloud, no account.

---

## Security model

AEGIS has two layers that are deliberately separate: a **local gate** that unlocks the application on one machine, and a **portable vault** that holds the actual private keys. Neither substitutes for the other.

**1. Local Startup Gate (per computer).**
On first run, AEGIS asks for a Startup Access Phrase and stores an Argon2id verifier (t=3, m=64 MiB, p=4) in the local data directory. Only the verifier is written — never the phrase itself. This gates the app on that machine. It is a convenience and UX boundary, not a defense against a local administrator (see [Known limitations](#known-limitations)).

**2. Portable Owner Vault (one file, many machines).**
`owner.vault` contains the RSA-4096 and ECDSA P-521 private keys, encrypted with a key derived from the Owner Vault password via Argon2id and sealed with AES-256-GCM. Copy the same file to another computer and it opens there with the same password. Up to 32 key generations are supported; each is either ACTIVE or RETIRED, and retired generations remain decryptable so old data and old signatures keep working.

**3. Envelope encryption.**
Every payload gets a fresh random 256-bit data encryption key (DEK). The DEK is wrapped with RSA-4096 OAEP-SHA512, and the payload is encrypted with AES-256-GCM in authenticated chunks. The finished envelope is signed with ECDSA P-521 / SHA-512. The header records which key generation produced it, so historical generations still decrypt.

**4. Two credentials, two jobs.**

| Credential | Scope | What it unlocks | Where it lives |
|---|---|---|---|
| **Startup Access Phrase** | Local, per computer | The app on this machine | Argon2id verifier in the local data dir |
| **Owner Vault Password** | Portable, per vault | The RSA/ECDSA private keys | Derived key inside `owner.vault` |

Losing the Startup Access Phrase affects one machine. Losing the Owner Vault Password means the private keys — and therefore the data — cannot be recovered anywhere. Changing one does not change the other.

**Primitives in use:**

| Primitive | Parameters | Purpose |
|---|---|---|
| Argon2id | t=3, m=64 MiB, p=4 | Derives the vault key and the startup verifier from human passwords |
| AES-256-GCM | 256-bit key, per-chunk nonces | Confidentiality and integrity of the vault and payload chunks |
| RSA-4096 OAEP-SHA512 | 4096-bit | Wraps the per-payload DEK |
| ECDSA P-521 / SHA-512 | P-521 | Signs envelopes and detached signatures |
| HKDF-SHA512 | — | Expands a master secret into independent sub-keys |
| Shamir SSS | GF(2^8) | Splits a secret into k-of-n shares |

---

## Known limitations

These are design properties, not bugs to be discovered later.

- **No forward secrecy and no per-message ratchet.** Keys are long-lived. If a private key is compromised, everything it ever protected is exposed.
- **No per-device revocation.** One vault is shared across devices. A copied vault is a copied identity; revoking one copy requires a new identity and re-encrypting the data.
- **Retired keys are retained.** Old generations stay in the vault so historical data remains readable. That is a deliberate trade-off between availability and blast radius.
- **The local Startup Gate can be bypassed by a local administrator.** Anyone with root/admin on the machine can modify the application or its files. Treat the gate as a speed bump, not a security boundary.
- **Python cannot guarantee memory zeroization.** Key material may persist in process memory, swap, or core dumps after use.
- **No hardware-backed key storage.** No TPM, Secure Enclave, or HSM integration. Keys live in a file.
- **No FIPS validation or independent certification.** The construction is conventional, but it is not certified.
- **The file format is custom.** It is implemented only by this project. There is no third-party reader, and no interoperability guarantee beyond the formats documented below.

---

## Installation

Pick one. Do not mix them in the same environment.

### a) Binary from Releases (no Python required)

Download the file for your platform from [Releases](https://github.com/Rezkymaulanaidh/AEGIS-Encryption-And-Decryption/releases), then verify it before running anything:

| Platform | Asset |
|---|---|
| Linux x86_64 | `aegis-linux-x86_64` |
| Windows x86_64 | `aegis-windows-x86_64.exe` |
| macOS arm64 | `aegis-macos-arm64` |

```bash
# Linux
sha256sum -c SHA256SUMS.txt
# macOS
shasum -a 256 -c SHA256SUMS.txt
```

```powershell
# Windows
Get-FileHash .\aegis-windows-x86_64.exe -Algorithm SHA256
# compare the printed hash with the matching line in SHA256SUMS.txt
```

The binaries are **unsigned**. Windows SmartScreen will likely warn on first launch, and macOS Gatekeeper will refuse to open an unnotarized binary until you explicitly allow it in System Settings. Verify the checksum first, then decide.

### b) With pipx (isolated, from Git)

```bash
pipx install git+https://github.com/Rezkymaulanaidh/AEGIS-Encryption-And-Decryption
aegis
```

### c) From source

```bash
git clone https://github.com/Rezkymaulanaidh/AEGIS-Encryption-And-Decryption.git
cd AEGIS-Encryption-And-Decryption

python3 -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
python aegis.py
```

> Never install with `sudo pip`, and never use `--break-system-packages`. Use a virtual environment or pipx. AEGIS needs no system-wide privileges and no network access at runtime.

Runtime dependencies: `cryptography>=46.0.4,<51` and `argon2-cffi>=25.1.0,<26`. Development adds `pytest>=9.0.0,<10`.

---

## First run

1. Start the app (`aegis` or `python aegis.py`).
2. Create a **Startup Access Phrase** — at least 16 characters. This unlocks AEGIS on this computer only.
3. Create the **Owner Vault** — choose a path (default: `owner.vault` in the data directory) and a password of at least 16 characters. This is the credential that protects your private keys. Store it somewhere other than next to the vault file.
4. Save `owner.vault` to an encrypted backup and to a USB stick. Two separate locations, not one.
5. Encrypt a short test string, then decrypt it and confirm it matches.
6. Make a second copy of the vault, then **test restoring it** — close the app, reopen from the restored copy, and decrypt the test string again. An untested backup is not a backup.
7. Optionally rotate to a new key generation and confirm the old ciphertext still decrypts.

Default data locations (override with `AEGIS_DATA_DIR`):

| Platform | Path |
|---|---|
| Linux | `~/.local/share/aegis` |
| macOS | `~/Library/Application Support/AEGIS` |
| Windows | `%LOCALAPPDATA%\AEGIS` |

---

## Usage

The main menu:

| # | Option | Notes |
|---|---|---|
| 1 | Owner Key Vault / Keyring Management | Create, open, back up, rotate, change password |
| 2 | Encrypt Text | Vault required |
| 3 | Decrypt Text | Vault required |
| 4 | Encrypt File | Vault required, streamed |
| 5 | Decrypt File | Vault required, verifies before writing |
| 6 | Digital Signatures | Sign/verify text and files (ECDSA P-521) |
| 7 | Hashing Engine | Text and files |
| 8 | Shamir Secret Sharing | Split and recombine k-of-n |
| 9 | Secure Random Generator | Passwords, keys, tokens |
| 10 | Complete Tutorial | 8 pages, start to finish |
| 11 | Legacy Decryption | Read-only, older formats |
| 12 | Algorithm Information | What is used and why |
| 13 | Security Center | Versions, key fingerprints, audit log |
| 14 | Lock Owner Vault | Releases key references |
| 15 | Change Startup Access Phrase | Local only; requires vault re-auth |

CLI flags:

```bash
python aegis.py --version     # print version and exit
python aegis.py --self-test   # isolated end-to-end check; no user data touched
```

---

## Key rotation & lifecycle

Each key generation is either **ACTIVE** or **RETIRED**, and a vault holds at most **32 generations**.

- New encryption and new signatures always use the ACTIVE RSA-4096 generation.
- Rotation retires the current generation and creates a new ACTIVE one.
- Rotation does **not** break existing ciphertexts or signatures. Envelope headers and signature headers record the key ID that produced them, so old material keeps verifying and decrypting against its retired generation.
- Retired generations remain in the vault on purpose. Removing them would make their data unreadable.

Rotation is the right response to a suspected key exposure *going forward*. It does not retroactively protect data that was already captured.

---

## File formats & compatibility

| Artifact | Magic / format | Compatibility notes |
|---|---|---|
| Owner Vault | `AEGIS-OWNER-VAULT-V3` | Legacy V2 vaults are readable and are migrated on rotation or password change |
| Envelope (text/file) | `AEGIS2E1` | Chunked AES-256-GCM, RSA-4096-wrapped DEK, ECDSA P-521 signature |
| Legacy file | `AEGIS2V2` | Read-only via Legacy Decryption |
| Detached signature | `AEGISSIG2` | Text and file signatures |

**Format versions are independent of the product version.** The `V2` and `V3` in these identifiers describe on-disk structures, not releases of AEGIS. They are never renamed and never reused, which is why data written by an older build still opens in a newer one. New builds only add formats; they do not invalidate old ones.

---

## Testing

```bash
python aegis.py --self-test    # fast end-to-end smoke test, no user data touched
python -m pytest -q            # full suite: 38 tests, several minutes
```

The suite is slow by design: it generates real RSA-4096 keys and runs real Argon2id derivations rather than mocking them. Expect roughly 5–6 minutes for a full run.

CI runs on Linux, macOS, and Windows across Python 3.11, 3.12, and 3.13. CI coverage is not the same as manual testing — the author has not hand-tested every platform, and reports from macOS and Windows users are especially welcome.

---

## Project layout

```
AEGIS-Encryption-And-Decryption/
├── aegis.py                        # the entire application (~3300 lines)
├── test_aegis.py                   # 38 pytest tests
├── requirements.txt
├── requirements-dev.txt
├── pyproject.toml
├── README.md
├── LICENSE
├── NOTICE
├── SECURITY.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── .gitignore
├── docs/
│   └── internal-security-review.md
└── .github/
    ├── ISSUE_TEMPLATE/
    └── workflows/
        ├── ci.yml
        └── release.yml
```

---

## Reporting security issues

Please do not open a public issue for a vulnerability. Use GitHub's **private vulnerability reporting** on this repository, as described in [SECURITY.md](SECURITY.md). Include reproduction steps, affected version, and platform. Good-faith reports are appreciated, and credit will be given unless you prefer otherwise.

---

## License

AEGIS is licensed under the **GNU Affero General Public License v3.0 or later** (AGPL-3.0-or-later). In short: if you modify AEGIS and let others use it — over a network or by distributing it — you must offer them the corresponding source code under the same license. See [LICENSE](LICENSE) for the binding text.

Copyright 2026 Rezkymaulanaidh. See [NOTICE](NOTICE) for third-party components.

---

## Credits

Written by **Rezkymaulanaidh**, with substantial AI assistance and a lot of iteration.

Standing on the shoulders of [pyca/cryptography](https://github.com/pyca/cryptography) and [argon2-cffi](https://github.com/hynek/argon2-cffi), which do the actual cryptographic work. AEGIS is the packaging, the policy, and the user interface around them.
