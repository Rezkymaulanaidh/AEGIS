# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-14

### Changed

- Relicensed from AGPL-3.0-or-later to the **MIT License**. Copies obtained while
  1.0.0 and 1.0.1 were published remain available under AGPL-3.0-or-later for
  those versions; this repository, and every later release, is MIT.

## [1.0.1] - 2026-12-14

Maintenance release after a post-publication review. No file-format changes; every
vault, envelope, and signature written by 1.0.0 still opens and verifies.

### Security

- The legacy KDF progress output no longer prints fragments of the derived
  intermediate stages or the master key. Only timings are shown, so key material
  cannot end up in a screenshot, terminal scrollback, or screen recording.
- Exiting from the main menu now clears the in-memory vault reference and records
  `owner_vault_closed` in the audit log, matching the explicit "Lock Owner Vault"
  action.

### Changed

- The repository was renamed from `AEGIS-Encryption-And-Decryption` to **AEGIS**.
  Documentation, package metadata, clone instructions, the project layout, and the
  issue-template links were updated to the new URL.

### Fixed

- The README project layout advertised 38 tests; the suite contains 40.

## [1.0.0] - 2026-11-25

First public release. The engine was developed internally as "AEGIS V3.0"; this
repository replaces the earlier private build.

### Added

- Local Startup Gate, per computer, backed by an Argon2id verifier with no stored
  password.
- Portable Owner Vault protected by Argon2id and AES-256-GCM, holding RSA-4096
  and ECDSA P-521 key material across up to 32 ACTIVE or RETIRED generations.
- Envelope encryption: a fresh data-encryption key per payload, wrapped with RSA-4096
  OAEP-SHA512, payload encrypted with chunked AES-256-GCM, and signed with ECDSA P-521.
- Streaming file encryption in 1 MiB chunks, verifying before any output.
- Detached signatures for arbitrary files.
- Hashing with SHA3-512, SHA3-256, SHA-512/256, BLAKE2b, BLAKE2s, SHAKE-256.
- Shamir Secret Sharing over GF(2^8).
- Password strength analyzer and a cryptographically secure random generator.
- Security Center with a metadata-only JSONL audit log.
- Read-only decryption of files from legacy 2048-bit and 3072-bit generations.
- An 8-page in-app tutorial.

### Security

- Argon2id key derivation with t=3, m=64 MiB, p=4.
- AES-256-GCM authenticated encryption for all vault and payload data.
- RSA-4096 OAEP-SHA512 key wrapping and ECDSA P-521 signatures.
- Decryption verifies integrity before writing any output.
- Output files are written atomically and never clobber an existing file.
- Symbolic links are rejected as output targets.
- All readers are bounded, so malformed input cannot force unbounded allocation.
- The audit log records metadata only, never secrets, and rotates as it grows.
- A single-instance lock prevents concurrent runs from corrupting vault state.

### Fixed

- The interface no longer crashes on Windows consoles using legacy code pages
  (cp1252, cp850), where printing the banner raised `UnicodeEncodeError` before
  any output appeared. The console is switched to UTF-8 with ANSI escape support
  when available, and otherwise degrades to replacement characters.
- Retry with backoff on transient failures.
- Strict JSON parsing, with no permissive fallbacks.

### Changed

- Renamed from the internal "AEGIS V3.0" build to **AEGIS**, with semantic versioning for
  releases.
- The product version is decoupled from the file-format version. Format magic bytes are
  independent identifiers and are never renamed.

### Compatibility

- Vaults, envelopes, and signatures from the earlier internal build still open.
- New encryption requires RSA-4096 key generations.
- Legacy 2048-bit and 3072-bit generations stay readable but cannot be activated
  for new encryption.

### Known limitations

- No forward secrecy: compromise of a long-term private key exposes past payloads that used it.
- One vault is shared across devices, with no per-device revocation, and retired key
  generations are retained and remain usable for decryption.
- The local Startup Gate is bypassable by a local administrator, so it is not a root security
  boundary.
- Python cannot guarantee memory zeroization, and there are no hardware-backed keys.
- Not FIPS-validated, and the file format is custom and has not been independently audited.

## Links

[1.0.2]: https://github.com/Rezkymaulanaidh/AEGIS/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Rezkymaulanaidh/AEGIS/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Rezkymaulanaidh/AEGIS/releases/tag/v1.0.0
