"""Functional test suite (T01-T07) for SealShare normal operation."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sealshare.crypto import (
    decrypt_envelope,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
    generate_keypair,
    inspect_file,
    load_private_key,
    load_public_key,
    public_key_fingerprint,
    save_keypair,
)


@pytest.fixture(scope="module")
def actors():
    alice_priv, alice_pub = generate_keypair(2048)
    bob_priv, bob_pub = generate_keypair(2048)
    return {
        "alice_priv": alice_priv,
        "alice_pub": alice_pub,
        "bob_priv": bob_priv,
        "bob_pub": bob_pub,
    }


def test_t01_empty_file_roundtrip(actors):
    """T01: Zero-byte file encrypts and decrypts accurately."""
    env = encrypt_bytes(b"", "empty.txt", actors["alice_priv"], actors["bob_pub"])
    plaintext, header = decrypt_envelope(env, actors["bob_priv"], actors["alice_pub"])
    assert plaintext == b""
    assert header["filename"] == "empty.txt"
    assert header["plaintext_size"] == 0


def test_t02_utf8_text_roundtrip(actors, tmp_path: Path):
    """T02: UTF-8 text file round-trips identically through encrypt_file/decrypt_file."""
    src = tmp_path / "memo.txt"
    env_path = tmp_path / "memo.txt.seal.json"
    out_path = tmp_path / "recovered.txt"
    content = "Confidential semester report — Mataram 2026.\nLine 2: αβγδ.".encode("utf-8")
    src.write_bytes(content)

    encrypt_file(src, env_path, actors["alice_priv"], actors["bob_pub"])
    header = decrypt_file(env_path, out_path, actors["bob_priv"], actors["alice_pub"])

    assert out_path.read_bytes() == content
    assert header["filename"] == "memo.txt"
    assert header["plaintext_size"] == len(content)


def test_t03_binary_payload_roundtrip(actors):
    """T03: 256 KiB random binary payload recovers bit-for-bit."""
    payload = os.urandom(256 * 1024)
    env = encrypt_bytes(payload, "archive.bin", actors["alice_priv"], actors["bob_pub"])
    recovered, header = decrypt_envelope(env, actors["bob_priv"], actors["alice_pub"])
    assert recovered == payload
    assert header["plaintext_size"] == len(payload)


def test_t04_probabilistic_encryption(actors):
    """T04: Encrypting identical plaintext twice yields distinct nonces, wrapped keys, ciphertexts, and signatures."""
    data = b"Repeat message for semantic security verification."
    env1 = encrypt_bytes(data, "doc.txt", actors["alice_priv"], actors["bob_pub"])
    env2 = encrypt_bytes(data, "doc.txt", actors["alice_priv"], actors["bob_pub"])

    assert env1["nonce"] != env2["nonce"]
    assert env1["wrapped_key"] != env2["wrapped_key"]
    assert env1["ciphertext"] != env2["ciphertext"]
    assert env1["signature"] != env2["signature"]


def test_t05_rsa_3072_support():
    """T05: Stronger RSA-3072 key pairs work end-to-end."""
    s_priv, s_pub = generate_keypair(3072)
    r_priv, r_pub = generate_keypair(3072)
    data = b"Protected under RSA-3072 and AES-256-GCM."

    env = encrypt_bytes(data, "secret3072.txt", s_priv, r_pub)
    recovered, _ = decrypt_envelope(env, r_priv, s_pub)
    assert recovered == data


def test_t06_key_persistence_and_fingerprint(actors, tmp_path: Path):
    """T06: Encrypted PKCS#8 PEM save/load preserves key material and SHA-256 fingerprint."""
    priv_path = tmp_path / "alice.priv.pem"
    pub_path = tmp_path / "alice.pub.pem"

    fp_saved = save_keypair(actors["alice_priv"], priv_path, pub_path, "StrongPass!2026")
    loaded_priv = load_private_key(priv_path, "StrongPass!2026")
    loaded_pub = load_public_key(pub_path)

    assert len(fp_saved) == 64
    assert public_key_fingerprint(loaded_priv.public_key()) == fp_saved
    assert public_key_fingerprint(loaded_pub) == fp_saved
    assert b"ENCRYPTED PRIVATE KEY" in priv_path.read_bytes()


def test_t07_inspect_envelope_metadata(actors, tmp_path: Path):
    """T07: inspect_file reports envelope metadata and binary field sizes without private keys."""
    src = tmp_path / "notes.txt"
    env_path = tmp_path / "notes.seal.json"
    src.write_bytes(b"Hello inspect test.")

    encrypt_file(src, env_path, actors["alice_priv"], actors["bob_pub"])
    info = inspect_file(env_path)

    assert info["version"] == "1.0"
    assert info["header"]["filename"] == "notes.txt"
    assert info["header"]["plaintext_size"] == 19
    assert info["wrapped_key_bytes"] == 256  # RSA-2048 modulus size
    assert info["signature_bytes"] == 256
    # inner payload = 32-byte SHA-256 + 19-byte plaintext + 16-byte GCM tag = 67 bytes
    assert info["ciphertext_bytes"] == 32 + 19 + 16
