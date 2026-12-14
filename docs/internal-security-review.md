# Internal Security Review

> **This is not an independent audit.**
> It is a self-conducted static review and test report, written by the author of
> the code, on a single Linux machine. It has no external validity, no third-party
> sign-off, and no certification value. Read it as a changelog of what was
> checked, not as a guarantee.

## Context

This document was produced during the development of the engine that shipped as
AEGIS 1.0.0. At that time the build was labelled internally "AEGIS V3.0". The
product name and version scheme changed for the public release; the cryptographic
design and file formats did not. Format identifiers such as
`AEGIS-OWNER-VAULT-V3`, `AEGIS2E1`, `AEGIS2V2` and `AEGISSIG2` are unchanged and
remain the authoritative on-disk format versions.

Report date: 8 November 2026.

## Summary

The reviewed build introduced a multi-generation Owner Vault, retained the
ability to open the previous vault format, and added an in-application tutorial.
The startup gate remained a local, per-computer verifier. The whole program is
still a single Python file.

## Components reviewed

- Startup gate and its local state files.
- Owner Vault (previous and current format), Argon2id, AES-256-GCM.
- PKCS#8 private key serialization inside the encrypted vault payload.
- ACTIVE / RETIRED keyring and the generation limit.
- RSA-4096 OAEP-SHA512 for DEK wrapping.
- ECDSA P-521 / SHA-512 for signatures.
- AES-256-GCM chunked envelope.
- Streaming file encryption and decryption.
- Atomic output, backup, bounded input readers, and symlink checks.
- Metadata-only audit log and log rotation.
- Legacy decrypt-only code paths.
- In-application tutorial.

## Hardening measures present in the reviewed build

1. One owner identity can hold up to 32 RSA-4096 / ECDSA P-521 generations.
2. Exactly one generation is ACTIVE. Retired generations stay encrypted inside the
   vault so historical ciphertexts and signatures remain verifiable.
3. Rotation and activation require re-authentication with the vault password.
4. RSA/ECDSA fingerprints are re-derived from the actual public keys when the
   vault is sealed or opened; duplicate generation IDs and duplicate key
   fingerprints are rejected.
5. Legacy RSA-2048/3072 generations remain readable but cannot be activated for
   new encryption.
6. Vault mutations reject stale sessions by comparing the on-disk vault hash.
7. Previous-format vaults still open; rotation or password change with an active
   RSA-4096 generation migrates the serialization to the current format.
8. An eight-page interactive tutorial covers installation, first setup,
   credentials, keyring, operations, backup, recovery, and security limits.

## Tests executed

Environment:

- OS: Linux x86_64, kernel 6.18.57.
- Python: 3.13.5.
- cryptography: 46.0.4.
- argon2-cffi: 25.1.0.
- pytest: 9.0.2.

Results:

| Check | Result |
|---|---:|
| Automated test suite | **38/38 PASS** |
| Built-in `--self-test` | **PASS** |
| `py_compile` | **PASS** |
| AST parse | **PASS** |
| CLI `--version` | **PASS** |
| First-run pseudo-terminal setup wizard | **PASS** |
| Startup phrase enrollment | **PASS** |
| Second-run local phrase authentication | **PASS** |
| Clean application exit | **PASS** |
| ZIP integrity (`unzip -t`) | **PASS** |
| SHA-256 manifest verification | **PASS** |

Keyring tests covered rotation, re-activation, decryption of historical
envelopes, verification of older signatures, wrong passwords, the 32-generation
limit, out-of-band vault modification, migration from the previous vault format,
and refusal to re-activate a legacy RSA-2048 generation.

File tests covered multi-chunk round-trip, empty files, truncation, tampering,
path collisions, symlink inputs, no-clobber output, and the guarantee that no
plaintext is published before every stream chunk authenticates.

Startup gate tests covered the Argon2id verifier storing no original phrase,
minimum length, retry limits, an exclusive instance lock, and rejection of
invalid lockout timestamps.

## Additional static checks

- `ast.parse` succeeds.
- `py_compile` succeeds.
- No hard-coded startup phrase was found in the source.
- No `breakpoint()` or `pdb.set_trace()` calls were found.
- The Python 3.11 minimum is enforced at startup.
- The tutorial entry point from the main menu was verified.
- The keyring generator is capped at 32 generations.

`bandit`, `ruff`, and `pip-audit` were unavailable in the review environment, so
no results from those scanners were recorded. `pip check` reported an external
conflict unrelated to AEGIS: `moviepy 2.2.1` requires Pillow `<12` while the
image shipped Pillow `12.3.0`. The application and its tests ran normally and the
third-party conflict was left untouched.

> Update: the repository now runs `ruff`, `bandit`, and `pip-audit` in CI on
> every push. That closes the tooling gap, but it does not turn this document
> into an independent audit.

## Open findings

### High — single portable vault model

Every copy of the Owner Vault carries the same private keys. A local startup
verifier cannot revoke access on a copy already taken to another machine. There
is no device registration, no per-device key, and no device-specific revocation.

### High — no forward secrecy

The DEK is wrapped with a static RSA public key. Compromise of that RSA private
key exposes every historical envelope created under it.

### Medium — retired keys are retained

Retired generations are required to read old data and verify old signatures.
"Retired" does not mean "safe from compromise"; every generation still lives
inside the same encrypted vault.

### Medium — the startup gate is local

The verifier is Argon2id-protected, but the retry state files can be edited by
anyone who controls the OS account. The gate is not a substitute for the vault
password and is not a security boundary against a local administrator.

### Medium — memory resilience

Python cannot guarantee zeroization of key material from RAM. Malware, a
debugger, or local access while the vault is open can obtain plaintext or
secrets.

### Not verified

- Direct testing on Windows.
- Direct testing on macOS.
- Independent third-party code audit.
- Penetration testing and extensive fuzzing.
- FIPS certification.

## Recommendations before using this for important data

1. Back up the Owner Vault before upgrading or rotating keys.
2. Test opening that backup in a separate environment.
3. Keep the original ciphertext and the source plaintext until a decryption
   result has been verified.
4. Do not treat the startup gate as the only protection.
5. Do not delete retired generations while historical data still needs them.
6. Test the package on every target OS before claiming a validated
   cross-platform build.

## Verdict

**The reviewed build is suitable for further testing and limited use after a
verified backup.** A 38/38 test result proves that the available scenarios pass.
It does not prove the software is free of defects or vulnerabilities.

## Follow-up review — 14 December 2026

Scope: full read of `aegis.py` (3.3k lines) and `test_aegis.py`, plus the published
1.0.0 tree after the repository was renamed to `AEGIS`. This is still a
self-review on one Linux machine, not an independent audit.

Tooling on Python 3.12.3 with `cryptography` and `argon2-cffi` from
`requirements.txt`:

| Check | Result |
|---|---:|
| `pytest` | **40/40 PASS** (about 3–4 minutes) |
| `python aegis.py --self-test` | **PASS** |
| `ruff check --select F,E9` | **PASS**, no findings |
| `bandit -q -ll -r aegis.py` | **PASS**, no findings at medium severity or above |

What was re-verified by reading the code:

- Nonces are a random 4-byte prefix plus an 8-byte chunk counter under a fresh
  per-envelope 256-bit DEK, so a nonce is never reused under the same key.
- Every chunk is bound to the header hash, its index, and its plaintext length
  through AEAD associated data; a reordered, duplicated, or truncated stream fails.
- The detached signature over the whole signed region is verified before the RSA
  private key unwraps the DEK, and all payload chunks are authenticated into a
  private spool before any plaintext is published.
- Vault metadata is authenticated as AEAD associated data, KDF parameters are
  pinned to the compiled constants, and generation IDs and key fingerprints are
  re-derived from the actual key material on both seal and open.
- Output files are staged in private same-directory temporary files, published
  atomically, and created with mode `0600`; symlinked targets are rejected.
- Startup-gate state and audit log are opened with `O_NOFOLLOW`, the state file is
  size-bounded and strictly parsed, and every authentication decision uses
  `hmac.compare_digest`.

Changes made in this review (released as 1.0.1):

- `KeyDerivationEngine.derive_master_key` printed the first eight bytes of the
  PBKDF2 output, the scrypt output, and the combined master key. Progress output
  is now timings only.
- Exiting from the main menu cleared the vault reference without an audit event.
  It now records `owner_vault_closed`, the same as the explicit lock action.

Residual findings, unchanged in severity:

- **Low — plaintext spill to the system temp directory.** `decrypt_stream` spools
  authenticated plaintext to a `SpooledTemporaryFile` once it exceeds 8 MiB. The
  file is created by `tempfile` with mode `0600` in the OS temporary directory,
  so it is readable by the same user and by root while decryption runs. Set
  `TMPDIR` to a private directory if that matters for your threat model.
- **Low — local denial of service.** Ten failed startup phrases force the
  Owner-Vault recovery flow. Any local user of the same account can trigger it;
  confidentiality is unaffected.
- **Low — legacy v1 decrypt is in-memory.** Files above 512 MiB are rejected
  rather than streamed.

None of these change the verdict above.

