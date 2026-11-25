from pathlib import Path

import pytest

from aegis import (
    AegisEnvelope,
    AegisDetachedSignature,
    EnvelopeError,
    FileEncryptor,
    KeyDerivationEngine,
    OwnerVault,
    TripleLayerCipher,
    VaultError,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.asymmetric.ec import SECP521R1
from datetime import datetime, timezone
import hmac
import os
import json
import uuid


@pytest.fixture(scope="module")
def vault(tmp_path_factory):
    root = tmp_path_factory.mktemp("aegis-vault")
    path = root / "owner.vault"
    password = "Test-Only-Passphrase-9472!"
    created = OwnerVault.create(path, password, rsa_bits=4096)
    opened = OwnerVault.open(path, password)
    return root, path, password, created, opened


def test_vault_wrong_password_rejected(vault):
    _, path, _, _, _ = vault
    with pytest.raises(VaultError):
        OwnerVault.open(path, "Definitely-Wrong-Password!")


def test_vault_backup_and_password_change(vault):
    root, path, old_password, opened, _ = vault
    backup_dir = root / "external"
    backup_dir.mkdir()
    backup = backup_dir / "owner-backup.vault"
    OwnerVault.backup(path, backup)
    restored = OwnerVault.open(backup, old_password)
    assert restored["owner_id"] == opened["owner_id"]
    new_password = "Another-Strong-Passphrase-2026!"
    OwnerVault.change_password(opened, new_password)
    assert OwnerVault.open(path, new_password)["owner_id"] == opened["owner_id"]
    with pytest.raises(VaultError):
        OwnerVault.open(path, old_password)


def test_text_envelope_randomized_round_trip_and_tamper(vault):
    _, _, _, _, opened = vault
    message = "Same plaintext must produce fresh ciphertext."
    one = AegisEnvelope.encrypt_bytes(message.encode(), opened)
    two = AegisEnvelope.encrypt_bytes(message.encode(), opened)
    assert one != two
    assert AegisEnvelope.decrypt_bytes(one, opened).decode() == message
    damaged = bytearray(one)
    damaged[len(damaged) // 2] ^= 0x01
    with pytest.raises(EnvelopeError):
        AegisEnvelope.decrypt_bytes(bytes(damaged), opened)


def test_detached_signature(vault):
    _, _, _, _, opened = vault
    message = "Signature test, exact text."
    signature = AegisDetachedSignature.sign_text(message, opened)
    assert AegisDetachedSignature.verify_text(message, signature, opened)
    with pytest.raises(ValueError):
        AegisDetachedSignature.verify_text(message + " changed", signature, opened)


def test_streaming_file_round_trip_and_path_collision(vault):
    root, _, _, _, opened = vault
    source = root / "source.bin"
    encrypted = root / "source.bin.aegis"
    recovered = root / "recovered.bin"
    original = bytes(range(256)) * 38000  # > 8 MiB, exercises spool-to-disk staging
    source.write_bytes(original)
    with pytest.raises(ValueError):
        AegisEnvelope.encrypt_file(source, source, opened)
    AegisEnvelope.encrypt_file(source, encrypted, opened)
    result = AegisEnvelope.decrypt_file(encrypted, recovered, opened)
    assert recovered.read_bytes() == original
    assert result["chunks"] >= 2
    with pytest.raises(ValueError):
        AegisEnvelope.decrypt_file(encrypted, encrypted, opened)


def test_truncated_file_is_rejected_without_output(vault):
    root, _, _, _, opened = vault
    source = root / "source-truncated.bin"
    encrypted = root / "source-truncated.aegis"
    recovered = root / "must-not-exist.bin"
    source.write_bytes(b"x" * 100_000)
    AegisEnvelope.encrypt_file(source, encrypted, opened)
    raw = encrypted.read_bytes()
    encrypted.write_bytes(raw[:-7])
    with pytest.raises(EnvelopeError):
        AegisEnvelope.decrypt_file(encrypted, recovered, opened)
    assert not recovered.exists()


def test_file_detached_signature_detects_change(vault):
    root, _, _, _, opened = vault
    source = root / "signed.bin"
    source.write_bytes(b"detached signature file test" * 50_000)
    signature = AegisDetachedSignature.sign_file(source, opened)
    assert AegisDetachedSignature.verify_file(source, signature, opened)
    source.write_bytes(source.read_bytes() + b"changed")
    with pytest.raises(ValueError):
        AegisDetachedSignature.verify_file(source, signature, opened)


def test_envelope_rejects_a_different_owner(tmp_path, vault):
    _, _, _, _, opened = vault
    second_path = tmp_path / "second-owner.vault"
    second = OwnerVault.create(
        second_path, "Second-Owner-Test-Passphrase!", rsa_bits=4096
    )
    envelope = AegisEnvelope.encrypt_bytes(b"owner-bound test", opened)
    with pytest.raises(EnvelopeError):
        AegisEnvelope.decrypt_bytes(envelope, second)


def test_vault_ciphertext_tamper_rejected(tmp_path):
    path = tmp_path / "tampered.vault"
    password = "Vault-Tamper-Test-Passphrase!"
    OwnerVault.create(path, password, rsa_bits=4096)
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(data)
    with pytest.raises(VaultError):
        OwnerVault.open(path, password)


from aegis import (StartupGate, StartupGateError, _atomic_write_bytes,
                   _atomic_stream_output, _aegis_local_data_dir)
import hashlib
import io
import struct
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import utils as asymmetric_utils


def test_startup_gate_hashes_phrase_and_never_stores_plaintext(tmp_path):
    gate = StartupGate(tmp_path / "local-aegis")
    phrase = "correct horse battery staple example 2026"
    owner_id = "31d58bf4-79cc-46c5-9f79-d61cc6bc4d8e"
    vault_id = "62f14bf2-68d9-46a1-a4ac-e75bc31de823"
    gate.enroll(phrase, owner_id, vault_id)
    raw = gate.state_path.read_text(encoding="utf-8")
    assert phrase not in raw
    assert gate.verify_phrase(phrase)
    assert not gate.verify_phrase("wrong phrase")
    assert not gate.verify_phrase("short")
    state = json.loads(raw)
    assert state["kdf"]["name"] == "Argon2id"
    assert state["kdf"]["memory_kib"] >= 19_456
    assert len(state["salt"]) > 0


def test_startup_gate_rejects_short_phrase_and_persists_attempt_limit(tmp_path):
    gate = StartupGate(tmp_path / "local-aegis")
    with pytest.raises(StartupGateError):
        gate.enroll("short-code", "31d58bf4-79cc-46c5-9f79-d61cc6bc4d8e",
                    "62f14bf2-68d9-46a1-a4ac-e75bc31de823")
    phrase = "a sufficiently long local passphrase"
    gate.enroll(phrase, "31d58bf4-79cc-46c5-9f79-d61cc6bc4d8e",
                "62f14bf2-68d9-46a1-a4ac-e75bc31de823")
    outcomes = [gate.record_failure() for _ in range(10)]
    assert outcomes[-1]["locked"] is True
    assert outcomes[-1]["attempts"] == 10
    assert json.loads(gate.state_path.read_text())["failed_attempts"] == 10
    # Recovery/re-enrollment is an explicit operation after Owner Vault proof
    # in the interactive flow; the programmatic primitive accepts the update.
    gate.enroll("another sufficiently long phrase",
                "31d58bf4-79cc-46c5-9f79-d61cc6bc4d8e",
                "62f14bf2-68d9-46a1-a4ac-e75bc31de823", overwrite=True)
    assert gate.verify_phrase("another sufficiently long phrase")
    gate.record_success()
    assert json.loads(gate.state_path.read_text())["failed_attempts"] == 0
    log = gate.audit_path.read_text(encoding="utf-8")
    assert "another sufficiently long phrase" not in log
    assert "correct horse battery staple example 2026" not in log


def test_atomic_writer_no_clobber_is_atomic_and_preserves_existing(tmp_path):
    target = tmp_path / "important.bin"
    target.write_bytes(b"original")
    with pytest.raises(FileExistsError):
        _atomic_write_bytes(target, b"replacement", overwrite=False)
    assert target.read_bytes() == b"original"
    with pytest.raises(FileExistsError):
        _atomic_stream_output(target, lambda stream: stream.write(b"replacement"), overwrite=False)
    assert target.read_bytes() == b"original"
    _atomic_write_bytes(target, b"replacement", overwrite=True)
    assert target.read_bytes() == b"replacement"


def test_decrypt_stream_does_not_emit_plaintext_before_all_chunk_tags_pass(vault):
    _, _, _, _, opened = vault
    plaintext = secrets.token_bytes(AegisEnvelope.CHUNK_SIZE + 4096)
    envelope = bytearray(AegisEnvelope.encrypt_bytes(plaintext, opened, "text"))
    header_len = struct.unpack(">I", envelope[8:12])[0]
    first_chunk_length_offset = 12 + header_len
    first_cipher_len = struct.unpack(">I", envelope[first_chunk_length_offset:first_chunk_length_offset+4])[0]
    second_chunk_length_offset = first_chunk_length_offset + 4 + first_cipher_len
    second_cipher_len = struct.unpack(">I", envelope[second_chunk_length_offset:second_chunk_length_offset+4])[0]
    # Corrupt the SECOND chunk after the first one has authenticated, then
    # re-sign the altered envelope using the owner's signing key. The ECDSA
    # signature passes but the second AEAD tag fails. The destination must
    # still remain empty (no partial plaintext may have escaped staging).
    flip_at = second_chunk_length_offset + 4 + second_cipher_len - 1
    envelope[flip_at] ^= 0x01
    sig_len = struct.unpack(">H", envelope[-2:])[0]
    unsigned = bytes(envelope[:-2-sig_len])
    digest = hashlib.sha512(unsigned).digest()
    new_sig = opened["ecdsa_private"].sign(
        digest, ec.ECDSA(asymmetric_utils.Prehashed(hashes.SHA512())))
    forged_by_owner = unsigned + new_sig + struct.pack(">H", len(new_sig))
    destination = io.BytesIO()
    with pytest.raises(EnvelopeError):
        AegisEnvelope.decrypt_stream(io.BytesIO(forged_by_owner), destination, opened, "text")
    assert destination.getvalue() == b""


def test_new_vault_rejects_weak_rsa_size(tmp_path):
    with pytest.raises(VaultError):
        OwnerVault.create(tmp_path / "weak.vault", "Long-Enough-Test-Vault-Passphrase!", rsa_bits=2048)


def test_backup_no_clobber_and_stream_integrity(tmp_path, vault):
    _, source, _, _, _ = vault
    backup = tmp_path / "backup.vault"
    backup.write_bytes(b"do-not-overwrite")
    with pytest.raises(FileExistsError):
        OwnerVault.backup(source, backup)
    assert backup.read_bytes() == b"do-not-overwrite"
    OwnerVault.backup(source, backup, overwrite=True)
    assert hashlib.sha256(backup.read_bytes()).digest() == hashlib.sha256(source.read_bytes()).digest()


def test_startup_gate_exclusive_instance_lock(tmp_path):
    gate_a = StartupGate(tmp_path / "local-aegis")
    gate_b = StartupGate(tmp_path / "local-aegis")
    gate_a.acquire_instance_lock()
    try:
        with pytest.raises(StartupGateError):
            gate_b.acquire_instance_lock()
    finally:
        gate_a.release_instance_lock()
    gate_b.acquire_instance_lock()
    gate_b.release_instance_lock()


def test_startup_state_rejects_infinite_lockout_timestamp(tmp_path):
    gate = StartupGate(tmp_path / "local-aegis")
    phrase = "long enough startup phrase for testing"
    gate.enroll(phrase, "31d58bf4-79cc-46c5-9f79-d61cc6bc4d8e",
                "62f14bf2-68d9-46a1-a4ac-e75bc31de823")
    state = json.loads(gate.state_path.read_text())
    state["next_allowed_at"] = float("inf")
    gate.state_path.write_text(json.dumps(state))
    with pytest.raises(StartupGateError):
        gate.verify_phrase(phrase)


def test_menu_refuses_vault_not_bound_to_local_gate(vault, tmp_path):
    from aegis import AegisV2Menu
    _, _, _, _, opened = vault
    gate = StartupGate(tmp_path / "local-aegis")
    gate.enroll("long enough local phrase 12345", "31d58bf4-79cc-46c5-9f79-d61cc6bc4d8e",
                "62f14bf2-68d9-46a1-a4ac-e75bc31de823")
    app = AegisV2Menu(startup_gate=gate)
    app.vault = opened
    with pytest.raises(VaultError):
        app._require_vault()


def test_bounded_reader_rejects_symlink_and_oversized_input(tmp_path):
    from aegis import _read_bytes_bounded
    regular = tmp_path / "regular.txt"
    regular.write_bytes(b"safe")
    assert _read_bytes_bounded(regular, 4) == b"safe"
    with pytest.raises(ValueError):
        _read_bytes_bounded(regular, 3)
    link = tmp_path / "linked.txt"
    try:
        link.symlink_to(regular)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable on this platform")
    with pytest.raises(ValueError):
        _read_bytes_bounded(link, 100)


def test_file_encryption_rejects_symlink_source_and_never_clobbers(tmp_path, vault):
    _, _, _, _, opened = vault
    source = tmp_path / "source.bin"
    source.write_bytes(b"original source contents")
    link = tmp_path / "source-link.bin"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable on this platform")
    with pytest.raises((ValueError, FileNotFoundError)):
        AegisEnvelope.encrypt_file(link, tmp_path / "should-not-exist.aegis", opened)
    target = tmp_path / "existing.aegis"
    target.write_bytes(b"keep this existing output")
    with pytest.raises(FileExistsError):
        AegisEnvelope.encrypt_file(source, target, opened)
    assert target.read_bytes() == b"keep this existing output"


def test_empty_file_round_trip(vault, tmp_path):
    _, _, _, _, opened = vault
    source = tmp_path / "empty.bin"
    encrypted = tmp_path / "empty.bin.aegis"
    recovered = tmp_path / "empty.recovered.bin"
    source.write_bytes(b"")
    encrypted_info = AegisEnvelope.encrypt_file(source, encrypted, opened)
    recovered_info = AegisEnvelope.decrypt_file(encrypted, recovered, opened)
    assert encrypted_info["size"] > 0
    assert recovered_info["plaintext_bytes"] == 0
    assert recovered.read_bytes() == b""


def test_security_audit_log_rotates_without_secrets(tmp_path):
    gate = StartupGate(tmp_path / "local-aegis")
    gate._ensure_private_dirs()
    gate.audit_path.write_bytes(b"x" * (5 * 1024 * 1024))
    gate._audit("test_security_event", "success", "31d58bf4-79cc-46c5-9f79-d61cc6bc4d8e")
    rotated = gate.audit_path.with_name(gate.audit_path.name + ".1")
    assert rotated.is_file()
    assert rotated.stat().st_size == 5 * 1024 * 1024
    log = gate.audit_path.read_text(encoding="utf-8")
    assert "test_security_event" in log
    assert "password" not in log.lower()
    assert "private_key" not in log.lower()


def _seal_legacy_v2_vault(legacy_vault, password):
    from aegis import _b64e, _canonical_json, _private_pem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    rsa_private = legacy_vault["rsa_private"]
    ecdsa_private = legacy_vault["ecdsa_private"]
    kdf = OwnerVault._kdf_metadata()
    metadata = {
        "format": "AEGIS-OWNER-VAULT", "version": 2,
        "owner_id": legacy_vault["owner_id"], "vault_id": legacy_vault["vault_id"],
        "rsa_key_id": __import__("aegis")._key_id(rsa_private.public_key()),
        "ecdsa_key_id": __import__("aegis")._key_id(ecdsa_private.public_key()),
        "kdf": kdf, "salt": _b64e(salt), "cipher": "AES-256-GCM", "nonce": _b64e(nonce),
    }
    payload = {
        "owner_id": legacy_vault["owner_id"], "vault_id": legacy_vault["vault_id"],
        "created_at": legacy_vault["created_at"],
        "rsa_private_pkcs8": _b64e(_private_pem(rsa_private)),
        "ecdsa_private_pkcs8": _b64e(_private_pem(ecdsa_private)),
    }
    key = OwnerVault._derive_vault_key(password, salt, kdf)
    magic = OwnerVault.LEGACY_MAGIC
    cipher = AESGCM(key).encrypt(nonce, _canonical_json(payload), magic + _canonical_json(metadata))
    outer = dict(metadata); outer["ciphertext"] = _b64e(cipher)
    return magic + _canonical_json(outer)


def test_v2_legacy_2048_vault_opens_but_cannot_encrypt_new_envelopes(tmp_path):
    path = tmp_path / "legacy-v2-2048.vault"
    password = "Legacy-V2-Compatibility-Passphrase!"
    legacy_vault = {
        "owner_id": str(uuid.uuid4()),
        "vault_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "rsa_private": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "ecdsa_private": ec.generate_private_key(SECP521R1()),
    }
    path.write_bytes(_seal_legacy_v2_vault(legacy_vault, password))
    opened = OwnerVault.open(path, password)
    assert opened["rsa_private"].key_size == 2048
    with pytest.raises(EnvelopeError):
        AegisEnvelope.encrypt_bytes(b"new encryption must require RSA-4096", opened, "text")
    old_generation_id = opened["active_generation_id"]
    OwnerVault.rotate_generation(opened, password)
    assert opened["active_generation_id"] != old_generation_id
    assert opened["key_generations"][0]["status"] == "retired"
    assert opened["key_generations"][0]["rsa_private"].key_size == 2048
    assert opened["key_generations"][-1]["rsa_private"].key_size == 4096
    reopened = OwnerVault.open(path, password)
    assert len(reopened["key_generations"]) == 2
    assert reopened["source_format_version"] == 3


def _make_legacy_v1_text(plaintext: bytes, password: str) -> bytes:
    """Build a known historical password-only block for decrypt-only tests."""
    salt = secrets.token_bytes(32)
    master = KeyDerivationEngine.derive_master_key(password, salt, show_progress=False)
    sub = KeyDerivationEngine.expand_keys(master, salt)
    nonce1, nonce2, iv3 = secrets.token_bytes(12), secrets.token_bytes(12), secrets.token_bytes(16)
    layer1 = AESGCM(sub["aes_key"]).encrypt(nonce1, plaintext, b"AEGIS-L1-AES-GCM-2024")
    layer2 = ChaCha20Poly1305(sub["chacha_key"]).encrypt(nonce2, layer1, b"AEGIS-L2-CHACHA20-POLY1305-2024")
    key3 = hashlib.blake2b(sub["chacha_key"] + sub["iv_seed"], digest_size=32).digest()
    pad_len = 16 - (len(layer2) % 16)
    padded = layer2 + bytes([pad_len]) * pad_len
    encryptor = Cipher(algorithms.AES(key3), modes.CBC(iv3)).encryptor()
    layer3 = encryptor.update(padded) + encryptor.finalize()
    meta = {"type": "text", "sha3": hashlib.sha3_256(plaintext).hexdigest()}
    meta_bytes = json.dumps(meta).encode()
    header = (TripleLayerCipher.MAGIC + TripleLayerCipher.VERSION +
              int(datetime.now(timezone.utc).timestamp()).to_bytes(8, "big") +
              len(meta_bytes).to_bytes(4, "big") + meta_bytes)
    payload = nonce1 + nonce2 + iv3 + len(layer3).to_bytes(8, "big") + layer3
    mac = hmac.new(sub["hmac_key"], header + payload, hashlib.sha3_512).digest()
    return salt + header + payload + mac


def _make_legacy_v2_file(content: bytes, password: str) -> bytes:
    """Build a historical streaming V2 file using the documented old layout."""
    salt = secrets.token_bytes(32)
    master = KeyDerivationEngine.derive_master_key(password, salt, show_progress=False)
    sub = KeyDerivationEngine.expand_keys(master, salt)
    h3 = hashlib.sha3_512(content).hexdigest()
    h2b = hashlib.blake2b(content, digest_size=64).hexdigest()
    meta = {"filename": "legacy.bin", "size": len(content), "format": 2,
            "sha3_512": h3, "blake2b": h2b, "chunk": FileEncryptor.CHUNK_SIZE,
            "encrypted_at": datetime.now(timezone.utc).isoformat()}
    meta_bytes = json.dumps(meta).encode()
    chunks = [content[i:i+FileEncryptor.CHUNK_SIZE]
              for i in range(0, len(content), FileEncryptor.CHUNK_SIZE)]
    header = (FileEncryptor.V2_MAGIC + salt + len(meta_bytes).to_bytes(4, "big") +
              meta_bytes + len(chunks).to_bytes(8, "big"))
    mac = hmac.new(sub["hmac_key"], header, hashlib.sha3_512)
    output = bytearray(header)
    key3 = hashlib.blake2b(sub["chacha_key"] + sub["iv_seed"], digest_size=32).digest()
    for index, plain in enumerate(chunks):
        counter = index.to_bytes(8, "big")
        n1 = hashlib.blake2b(sub["iv_seed"] + b"|N1|" + counter, digest_size=12).digest()
        n2 = hashlib.blake2b(sub["iv_seed"] + b"|N2|" + counter, digest_size=12).digest()
        iv3 = hashlib.blake2b(sub["iv_seed"] + b"|IV3|" + counter, digest_size=16).digest()
        layer1 = AESGCM(sub["aes_key"]).encrypt(n1, plain, b"AEGIS-F2-L1")
        layer2 = ChaCha20Poly1305(sub["chacha_key"]).encrypt(n2, layer1, b"AEGIS-F2-L2")
        pad_len = 16 - (len(layer2) % 16)
        padded = layer2 + bytes([pad_len]) * pad_len
        enc = Cipher(algorithms.AES(key3), modes.CBC(iv3)).encryptor()
        layer3 = enc.update(padded) + enc.finalize()
        blob = n1 + n2 + iv3 + len(layer3).to_bytes(8, "big") + layer3
        output.extend(blob)
        mac.update(blob)
    output.extend(mac.digest())
    return bytes(output)


def test_password_only_legacy_text_is_decrypt_only():
    password = "Legacy-Text-Compatibility-Passphrase!"
    plaintext = b"Historical password-only text must remain readable."
    raw = _make_legacy_v1_text(plaintext, password)
    salt, ciphertext = raw[:32], raw[32:]
    master = KeyDerivationEngine.derive_master_key(password, salt, show_progress=False)
    sub = KeyDerivationEngine.expand_keys(master, salt)
    recovered, _ = TripleLayerCipher.decrypt(ciphertext, sub)
    assert recovered == plaintext
    assert not hasattr(TripleLayerCipher, "encrypt")
    assert not hasattr(FileEncryptor, "encrypt_file")


def test_password_only_legacy_file_v2_remains_readable(tmp_path):
    password = "Legacy-File-Compatibility-Passphrase!"
    source = tmp_path / "legacy-source.bin"
    encrypted = tmp_path / "legacy-source.bin.aegis"
    recovered = tmp_path / "legacy-recovered.bin"
    content = b"Legacy V2 streaming file compatibility." * 3000
    source.write_bytes(content)
    encrypted.write_bytes(_make_legacy_v2_file(content, password))
    result = FileEncryptor.decrypt_file(str(encrypted), str(recovered), password)
    assert recovered.read_bytes() == content
    assert result["format"] == 2


def test_data_dir_override_uses_private_child_without_chmod_parent(tmp_path, monkeypatch):
    base = tmp_path / "shared-base"
    base.mkdir()
    if os.name == "posix":
        base.chmod(0o755)
    monkeypatch.setenv("AEGIS_DATA_DIR", str(base))
    resolved = _aegis_local_data_dir()
    assert resolved == base / "aegis"
    gate = StartupGate()
    gate._ensure_private_dirs()
    if os.name == "posix":
        assert base.stat().st_mode & 0o777 == 0o755
        assert gate.data_dir.stat().st_mode & 0o777 == 0o700


@pytest.fixture
def fresh_vault(tmp_path):
    path = tmp_path / "fresh-owner.vault"
    password = "Fresh-V3-Test-Passphrase-2026!"
    created = OwnerVault.create(path, password, rsa_bits=4096)
    opened = OwnerVault.open(path, password)
    return tmp_path, path, password, created, opened


# ── AEGIS V3 key lifecycle, migration and tutorial tests ───────────────────

def test_new_vault_is_v3_and_has_exactly_one_active_generation(fresh_vault):
    _, path, password, _, opened = fresh_vault
    assert path.read_bytes().startswith(OwnerVault.MAGIC)
    assert len(opened["key_generations"]) == 1
    assert opened["key_generations"][0]["status"] == "active"
    assert opened["active_generation_id"] == opened["key_generations"][0]["generation_id"]
    assert opened["rsa_private"].key_size == 4096
    assert OwnerVault.open(path, password)["source_format_version"] == 3


def test_key_rotation_preserves_historical_envelope_and_detached_signature(fresh_vault):
    _, path, password, _, opened = fresh_vault
    message = b"Historical data must remain accessible after rotation."
    envelope_old = AegisEnvelope.encrypt_bytes(message, opened, "text")
    signature_old = AegisDetachedSignature.sign_text(message.decode(), opened)
    old_generation_id = opened["active_generation_id"]
    old_rsa_id = __import__("aegis")._key_id(opened["rsa_private"].public_key())
    old_ecdsa_id = __import__("aegis")._key_id(opened["ecdsa_private"].public_key())

    new_generation = OwnerVault.rotate_generation(opened, password)
    assert new_generation["generation_id"] != old_generation_id
    assert opened["active_generation_id"] == new_generation["generation_id"]
    assert sum(g["status"] == "active" for g in opened["key_generations"]) == 1
    old = next(g for g in opened["key_generations"] if g["generation_id"] == old_generation_id)
    assert old["status"] == "retired"
    assert old["rsa_key_id"] == old_rsa_id
    assert old["ecdsa_key_id"] == old_ecdsa_id

    assert AegisEnvelope.decrypt_bytes(envelope_old, opened) == message
    assert AegisDetachedSignature.verify_text(message.decode(), signature_old, opened)
    envelope_new = AegisEnvelope.encrypt_bytes(message, opened, "text")
    assert AegisEnvelope.decrypt_bytes(envelope_new, opened) == message
    assert envelope_old != envelope_new
    reopened = OwnerVault.open(path, password)
    assert len(reopened["key_generations"]) == 2
    assert AegisEnvelope.decrypt_bytes(envelope_old, reopened) == message


def test_activate_retired_generation_switches_active_and_preserves_all_history(fresh_vault):
    _, path, password, _, opened = fresh_vault
    first_id = opened["active_generation_id"]
    first_message = b"encrypted with generation one"
    first_envelope = AegisEnvelope.encrypt_bytes(first_message, opened, "text")
    first_signature = AegisDetachedSignature.sign_text(first_message.decode(), opened)
    second = OwnerVault.rotate_generation(opened, password)
    second_message = b"encrypted with generation two"
    second_envelope = AegisEnvelope.encrypt_bytes(second_message, opened, "text")
    second_signature = AegisDetachedSignature.sign_text(second_message.decode(), opened)

    OwnerVault.activate_generation(opened, first_id, password)
    assert opened["active_generation_id"] == first_id
    assert next(g for g in opened["key_generations"] if g["generation_id"] == first_id)["status"] == "active"
    assert next(g for g in opened["key_generations"] if g["generation_id"] == second["generation_id"])["status"] == "retired"
    assert AegisEnvelope.decrypt_bytes(first_envelope, opened) == first_message
    assert AegisEnvelope.decrypt_bytes(second_envelope, opened) == second_message
    assert AegisDetachedSignature.verify_text(first_message.decode(), first_signature, opened)
    assert AegisDetachedSignature.verify_text(second_message.decode(), second_signature, opened)
    third_envelope = AegisEnvelope.encrypt_bytes(b"now back on generation one", opened, "text")
    assert AegisEnvelope.decrypt_bytes(third_envelope, opened) == b"now back on generation one"
    assert OwnerVault.open(path, password)["active_generation_id"] == first_id


def test_key_generation_wrong_password_does_not_change_vault(fresh_vault):
    _, path, _, _, opened = fresh_vault
    before = path.read_bytes()
    with pytest.raises(VaultError):
        OwnerVault.rotate_generation(opened, "Incorrect-Vault-Passphrase-000!")
    assert path.read_bytes() == before
    assert len(opened["key_generations"]) == 1


def test_keyring_generation_limit_is_enforced_before_key_creation(fresh_vault, monkeypatch):
    _, path, password, _, opened = fresh_vault
    monkeypatch.setattr(OwnerVault, "MAX_GENERATIONS", 1)
    before = path.read_bytes()
    with pytest.raises(VaultError):
        OwnerVault.rotate_generation(opened, password)
    assert path.read_bytes() == before


def test_vault_disk_change_is_detected_before_keyring_update(fresh_vault):
    _, path, password, _, opened = fresh_vault
    # Simulate another process replacing the vault bytes after this session opened it.
    path.write_bytes(path.read_bytes() + b"\n")
    before = path.read_bytes()
    with pytest.raises(VaultError):
        OwnerVault.rotate_generation(opened, password)
    assert path.read_bytes() == before
    assert len(opened["key_generations"]) == 1


def test_password_change_preserves_all_generations_and_reseals_v3(fresh_vault):
    _, path, password, _, opened = fresh_vault
    first_id = opened["active_generation_id"]
    OwnerVault.rotate_generation(opened, password)
    all_ids = [g["generation_id"] for g in opened["key_generations"]]
    new_password = "V3-Changed-Vault-Password-2026!"
    OwnerVault.change_password(opened, new_password)
    assert path.read_bytes().startswith(OwnerVault.MAGIC)
    reopened = OwnerVault.open(path, new_password)
    assert [g["generation_id"] for g in reopened["key_generations"]] == all_ids
    assert reopened["active_generation_id"] != first_id
    with pytest.raises(VaultError):
        OwnerVault.open(path, password)


def test_old_v2_legacy_vault_can_be_rotated_to_v3_without_changing_owner(vault, tmp_path):
    # A V2.5-style vault with RSA-4096 is migrated by the first keyring write.
    _, _, _, _, opened = vault
    old = {k: v for k, v in opened.items() if k not in ("disk_sha256", "key_generations", "active_generation_id", "source_format_version")}
    legacy_path = tmp_path / "owner-v2.vault"
    old["path"] = str(legacy_path)
    # Build genuine V2 serialization, not V3 _seal.
    legacy_path.write_bytes(_seal_legacy_v2_vault(old, "Legacy-Owner-Vault-Migration-Passphrase!"))
    before = OwnerVault.open(legacy_path, "Legacy-Owner-Vault-Migration-Passphrase!")
    owner_id, vault_id = before["owner_id"], before["vault_id"]
    OwnerVault.rotate_generation(before, "Legacy-Owner-Vault-Migration-Passphrase!")
    after = OwnerVault.open(legacy_path, "Legacy-Owner-Vault-Migration-Passphrase!")
    assert legacy_path.read_bytes().startswith(OwnerVault.MAGIC)
    assert after["source_format_version"] == 3
    assert after["owner_id"] == owner_id and after["vault_id"] == vault_id
    assert len(after["key_generations"]) == 2


def test_tutorial_paginates_all_eight_pages(monkeypatch, capsys):
    from aegis import AegisV3Menu
    actions = iter(["n"] * 8)
    monkeypatch.setattr("aegis.prompt", lambda *args, **kwargs: next(actions))
    monkeypatch.setattr("builtins.input", lambda *args, **kwargs: "")
    AegisV3Menu().tutorial_menu()
    output = capsys.readouterr().out
    assert "PERSIAPAN & INSTALASI" in output
    assert "KEYRING & GENERASI KUNCI" in output
    assert "BACKUP, USB & PEMULIHAN" in output
    assert "PEMECAHAN MASALAH" in output


def test_tutorial_is_reachable_from_main_menu_source():
    source = Path(__file__).with_name("aegis.py").read_text(encoding="utf-8")
    assert "COMPLETE TUTORIAL — START TO FINISH" in source
    assert 'elif choice == "10": self.tutorial_menu()' in source


def test_legacy_rsa_generation_cannot_be_reactivated_or_password_changed(tmp_path):
    path = tmp_path / "legacy-rsa-2048.vault"
    password = "Legacy-RSA2048-Test-Passphrase!"
    legacy = {
        "owner_id": str(uuid.uuid4()),
        "vault_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "rsa_private": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "ecdsa_private": ec.generate_private_key(SECP521R1()),
    }
    path.write_bytes(_seal_legacy_v2_vault(legacy, password))
    opened = OwnerVault.open(path, password)
    with pytest.raises(VaultError, match="RSA legacy 2048/3072"):
        OwnerVault.change_password(opened, "New-Password-For-Legacy-Vault-2026!")
    OwnerVault.rotate_generation(opened, password)
    legacy_generation = next(g for g in opened["key_generations"] if g["rsa_private"].key_size == 2048)
    before = path.read_bytes()
    with pytest.raises(VaultError, match="tidak dapat diaktifkan"):
        OwnerVault.activate_generation(opened, legacy_generation["generation_id"], password)
    assert path.read_bytes() == before
    assert opened["rsa_private"].key_size == 4096


def test_vault_seal_rejects_tampered_cached_fingerprint(fresh_vault):
    _, path, password, _, opened = fresh_vault
    before = path.read_bytes()
    opened["key_generations"][0]["rsa_key_id"] = "tampered-fingerprint"
    with pytest.raises(VaultError, match="Fingerprint key generation tidak konsisten"):
        OwnerVault.change_password(opened, "Changed-Password-For-Fingerprint-2026!")
    assert path.read_bytes() == before

# ── Console encoding regression ─────────────────────────────────────────────

def test_console_encoding_survives_legacy_codepage():
    """Windows cp1252 consoles used to crash on the first "✓" printed."""
    import io
    from aegis import _configure_console

    buffer = io.BytesIO()
    stream = io.TextIOWrapper(buffer, encoding="cp1252", errors="strict")
    assert _configure_console([stream]) is True
    stream.write("[\u2713] \u2550\u2551\u250c\u2500\u2514 \u25b6 \u2717 \u2192 \u00b7")
    stream.flush()
    assert buffer.getvalue().startswith(b"[\xe2\x9c\x93]")


def test_console_encoding_falls_back_to_replacement_characters():
    """A stream that cannot switch to UTF-8 must still not raise."""
    import io
    from aegis import _configure_console

    buffer = io.BytesIO()
    stream = io.TextIOWrapper(buffer, encoding="cp1252", errors="strict")
    assert _configure_console([stream]) in (True, False)
    stream.write("[\u2713]")
    stream.flush()
    assert buffer.getvalue()
