"""Negative security and threat-model test suite (S01-S17) for SealShare."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from sealshare.crypto import (
    PSS_SALT_BYTES,
    AuthorizationError,
    IntegrityError,
    KeyLoadError,
    _build_signing_input,
    decrypt_envelope,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
    generate_keypair,
    load_private_key,
    load_public_key,
    public_key_fingerprint,
    save_keypair,
)


def _flip_b64_byte(b64_str: str, index: int = 0) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    raw[index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


@pytest.fixture(scope="module")
def keyset():
    alice_priv, alice_pub = generate_keypair(2048)
    bob_priv, bob_pub = generate_keypair(2048)
    eve_priv, eve_pub = generate_keypair(2048)
    return {
        "alice_priv": alice_priv,
        "alice_pub": alice_pub,
        "bob_priv": bob_priv,
        "bob_pub": bob_pub,
        "eve_priv": eve_priv,
        "eve_pub": eve_pub,
    }


@pytest.fixture()
def valid_envelope(keyset):
    return encrypt_bytes(
        b"Top-secret budget draft for Bob.",
        "budget.txt",
        keyset["alice_priv"],
        keyset["bob_pub"],
    )


# --- Wrong credentials & keys (S01-S04) ---


def test_s01_wrong_private_key_passphrase(keyset, tmp_path: Path):
    """S01: Unlocking private key with wrong passphrase raises KeyLoadError."""
    priv_path = tmp_path / "alice.priv.pem"
    pub_path = tmp_path / "alice.pub.pem"
    save_keypair(keyset["alice_priv"], priv_path, pub_path, "CorrectHorse!99")

    with pytest.raises(KeyLoadError):
        load_private_key(priv_path, "WrongPassphrase")


def test_s02_empty_passphrase_rejected(keyset, tmp_path: Path):
    """S02: Empty passphrase is rejected when saving or loading private keys."""
    priv_path = tmp_path / "alice.priv.pem"
    pub_path = tmp_path / "alice.pub.pem"
    with pytest.raises(KeyLoadError):
        save_keypair(keyset["alice_priv"], priv_path, pub_path, "")

    save_keypair(keyset["alice_priv"], priv_path, pub_path, "ValidPass!1")
    with pytest.raises(KeyLoadError):
        load_private_key(priv_path, "")


def test_s03_unauthorized_recipient_rejected(keyset, valid_envelope):
    """S03: Eve cannot decrypt an envelope encrypted for Bob."""
    with pytest.raises(AuthorizationError):
        decrypt_envelope(valid_envelope, keyset["eve_priv"], keyset["alice_pub"])


def test_s04_wrong_sender_public_key_rejected(keyset, valid_envelope):
    """S04: Supplying Eve's public key when expecting Alice's envelope is rejected."""
    with pytest.raises(AuthorizationError):
        decrypt_envelope(valid_envelope, keyset["bob_priv"], keyset["eve_pub"])


# --- Data, tag, nonce, wrapped-key, header, and signature tampering (S05-S11) ---


def test_s05_ciphertext_bit_flip_detected(keyset, valid_envelope):
    """S05: Flipping a single bit in ciphertext fails verification."""
    tampered = copy.deepcopy(valid_envelope)
    tampered["ciphertext"] = _flip_b64_byte(tampered["ciphertext"], index=0)
    with pytest.raises(IntegrityError):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


def test_s06_gcm_tag_bit_flip_detected(keyset, valid_envelope):
    """S06: Flipping a bit in the trailing 16-byte GCM authentication tag fails verification."""
    tampered = copy.deepcopy(valid_envelope)
    tampered["ciphertext"] = _flip_b64_byte(tampered["ciphertext"], index=-1)
    with pytest.raises(IntegrityError):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


def test_s07_nonce_tampering_detected(keyset, valid_envelope):
    """S07: Flipping a bit in the 96-bit GCM nonce fails verification."""
    tampered = copy.deepcopy(valid_envelope)
    tampered["nonce"] = _flip_b64_byte(tampered["nonce"], index=3)
    with pytest.raises(IntegrityError):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


def test_s08_wrapped_key_tampering_detected(keyset, valid_envelope):
    """S08: Flipping a bit in the RSA-OAEP wrapped DEK fails verification."""
    tampered = copy.deepcopy(valid_envelope)
    tampered["wrapped_key"] = _flip_b64_byte(tampered["wrapped_key"], index=10)
    with pytest.raises(IntegrityError):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


def test_s09_signature_tampering_detected(keyset, valid_envelope):
    """S09: Flipping a bit in the RSA-PSS signature fails verification."""
    tampered = copy.deepcopy(valid_envelope)
    tampered["signature"] = _flip_b64_byte(tampered["signature"], index=5)
    with pytest.raises(IntegrityError):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


def test_s10_header_filename_tampering_detected(keyset, valid_envelope):
    """S10: Modifying unencrypted header filename after signing is rejected."""
    tampered = copy.deepcopy(valid_envelope)
    tampered["header"]["filename"] = "malicious.exe"
    with pytest.raises(IntegrityError):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


def test_s11_truncated_ciphertext_detected(keyset, valid_envelope):
    """S11: Truncating ciphertext bytes is rejected."""
    tampered = copy.deepcopy(valid_envelope)
    raw_ct = base64.b64decode(tampered["ciphertext"])
    tampered["ciphertext"] = base64.b64encode(raw_ct[:-8]).decode("ascii")
    with pytest.raises(IntegrityError):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


# --- Application-specific threats & defense-in-depth (S12-S17) ---


def test_s12_signature_stripping_and_impersonation_blocked(keyset, valid_envelope):
    """S12: Eve strips Alice's signature, substitutes Eve's fingerprint, and re-signs with Eve's key.

    Even if Bob checks the envelope against Eve's public key (so RSA-PSS passes),
    AES-256-GCM AAD binding still rejects the forged sender_fingerprint.
    """
    forged = copy.deepcopy(valid_envelope)
    forged["header"]["sender_fingerprint"] = public_key_fingerprint(keyset["eve_pub"])
    signing_input = _build_signing_input(
        forged["version"],
        forged["algorithms"],
        forged["header"],
        forged["wrapped_key"],
        forged["nonce"],
        forged["ciphertext"],
    )
    eve_sig = keyset["eve_priv"].sign(
        signing_input,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_BYTES),
        hashes.SHA256(),
    )
    forged["signature"] = base64.b64encode(eve_sig).decode("ascii")

    # Caught by AuthorizationError when Bob expects Alice, AND by GCM AAD when Bob checks Eve!
    with pytest.raises(AuthorizationError):
        decrypt_envelope(forged, keyset["bob_priv"], keyset["alice_pub"])
    with pytest.raises(IntegrityError, match="GCM"):
        decrypt_envelope(forged, keyset["bob_priv"], keyset["eve_pub"])


def test_s13_defense_in_depth_gcm_catches_resigned_tampered_ciphertext(keyset, valid_envelope):
    """S13: Even if tampered ciphertext is validly re-signed by Alice, AES-256-GCM rejects it."""
    tampered = copy.deepcopy(valid_envelope)
    tampered["ciphertext"] = _flip_b64_byte(tampered["ciphertext"], index=4)
    signing_input = _build_signing_input(
        tampered["version"],
        tampered["algorithms"],
        tampered["header"],
        tampered["wrapped_key"],
        tampered["nonce"],
        tampered["ciphertext"],
    )
    new_sig = keyset["alice_priv"].sign(
        signing_input,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_BYTES),
        hashes.SHA256(),
    )
    tampered["signature"] = base64.b64encode(new_sig).decode("ascii")

    with pytest.raises(IntegrityError, match="GCM"):
        decrypt_envelope(tampered, keyset["bob_priv"], keyset["alice_pub"])


def test_s14_algorithm_downgrade_rejected(keyset, valid_envelope):
    """S14: Altering algorithm policy metadata is rejected."""
    downgraded = copy.deepcopy(valid_envelope)
    downgraded["algorithms"]["cipher"] = "AES-128-ECB"
    with pytest.raises(IntegrityError, match="algorithm"):
        decrypt_envelope(downgraded, keyset["bob_priv"], keyset["alice_pub"])


def test_s15_weak_rsa_1024_key_rejected(tmp_path: Path):
    """S15: RSA keys shorter than 2048 bits are refused at generation and loading."""
    with pytest.raises(KeyLoadError):
        generate_keypair(1024)

    # Generate a raw 1024-bit key directly via cryptography and ensure loader refuses it.
    weak_priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    weak_priv_path = tmp_path / "weak.priv.pem"
    weak_pub_path = tmp_path / "weak.pub.pem"
    weak_priv_path.write_bytes(
        weak_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"pass123"),
        )
    )
    weak_pub_path.write_bytes(
        weak_priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    with pytest.raises(KeyLoadError, match="2048"):
        load_private_key(weak_priv_path, "pass123")
    with pytest.raises(KeyLoadError, match="2048"):
        load_public_key(weak_pub_path)


def test_s16_malformed_json_and_missing_fields_rejected(keyset, tmp_path: Path):
    """S16: Corrupt JSON or envelopes missing required keys are safely rejected."""
    bad_json = tmp_path / "corrupt.seal.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(IntegrityError):
        decrypt_file(bad_json, tmp_path / "out.txt", keyset["bob_priv"], keyset["alice_pub"])

    incomplete = tmp_path / "incomplete.seal.json"
    incomplete.write_text(json.dumps({"version": "1.0"}), encoding="utf-8")
    with pytest.raises(IntegrityError):
        decrypt_file(incomplete, tmp_path / "out2.txt", keyset["bob_priv"], keyset["alice_pub"])


def test_s17_fail_closed_leaves_no_output_file(keyset, tmp_path: Path):
    """S17: Failed decrypt_file never creates or leaves partial plaintext on disk."""
    src = tmp_path / "plan.txt"
    env_path = tmp_path / "plan.seal.json"
    out_path = tmp_path / "should_not_exist.txt"
    src.write_bytes(b"Sensitive launch schedule.")

    encrypt_file(src, env_path, keyset["alice_priv"], keyset["bob_pub"])
    data = json.loads(env_path.read_text(encoding="utf-8"))
    data["ciphertext"] = _flip_b64_byte(data["ciphertext"], index=2)
    env_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(IntegrityError):
        decrypt_file(env_path, out_path, keyset["bob_priv"], keyset["alice_pub"])

    assert not out_path.exists()
