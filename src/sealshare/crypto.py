"""Core cryptographic primitives and JSON envelope handling for SealShare.

Primitives (backed by OpenSSL via the Python ``cryptography`` library):
- AES-256-GCM (NIST SP 800-38D): authenticated file encryption with AAD binding.
- RSA-OAEP with SHA-256 / MGF1-SHA-256 (RFC 8017): symmetric key wrapping.
- RSA-PSS with SHA-256 / MGF1-SHA-256 (RFC 8017): sender digital signature.
- SHA-256 (FIPS 180-4): key fingerprints and inner plaintext integrity check.
- PKCS#8 PBES2 (RFC 8018): passphrase-encrypted RSA private key storage.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENVELOPE_VERSION = "1.0"
MIN_RSA_BITS = 2048
DEFAULT_RSA_BITS = 2048
AES_KEY_BYTES = 32       # 256-bit AES session key
GCM_NONCE_BYTES = 12     # 96-bit GCM nonce (NIST SP 800-38D)
PSS_SALT_BYTES = 32      # Equal to SHA-256 digest size (RFC 8017)
SHA256_BYTES = 32
SIGNATURE_DOMAIN = b"SEALSHARE-ENV-V1\n"

EXPECTED_ALGORITHMS: dict[str, str] = {
    "cipher": "AES-256-GCM",
    "key_wrap": "RSA-OAEP-SHA256",
    "signature": "RSA-PSS-SHA256",
    "hash": "SHA-256",
}


class SealShareError(Exception):
    """Base exception for all SealShare failures."""


class KeyLoadError(SealShareError):
    """Raised when a key cannot be loaded, unlocked, or fails policy checks."""


class AuthorizationError(SealShareError):
    """Raised when sender or recipient key fingerprints do not match."""


class IntegrityError(SealShareError):
    """Raised when tampering, forgery, corruption, or downgrade is detected."""


def _validate_rsa_key_size(key_size: int) -> None:
    if key_size < MIN_RSA_BITS:
        raise KeyLoadError(
            f"RSA key size {key_size} bits is below the minimum policy of {MIN_RSA_BITS} bits."
        )


def _canonical_json(obj: dict[str, Any]) -> bytes:
    """Serialize a dictionary deterministically to UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(text: Any, field_name: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise IntegrityError(f"Envelope field '{field_name}' must be a non-empty base64 string.")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise IntegrityError(f"Envelope field '{field_name}' contains invalid base64 data.") from exc


def _build_aad(
    version: str,
    algorithms: dict[str, str],
    header: dict[str, Any],
    wrapped_key_b64: str,
) -> bytes:
    """Bind envelope metadata and wrapped key as AES-256-GCM associated data."""
    return _canonical_json(
        {
            "version": version,
            "algorithms": algorithms,
            "header": header,
            "wrapped_key": wrapped_key_b64,
        }
    )


def _build_signing_input(
    version: str,
    algorithms: dict[str, str],
    header: dict[str, Any],
    wrapped_key_b64: str,
    nonce_b64: str,
    ciphertext_b64: str,
) -> bytes:
    """Construct domain-separated canonical bytes covered by the RSA-PSS signature."""
    payload = _canonical_json(
        {
            "version": version,
            "algorithms": algorithms,
            "header": header,
            "wrapped_key": wrapped_key_b64,
            "nonce": nonce_b64,
            "ciphertext": ciphertext_b64,
        }
    )
    return SIGNATURE_DOMAIN + payload


def generate_keypair(bits: int = DEFAULT_RSA_BITS) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """Generate a new RSA key pair enforcing minimum key strength."""
    _validate_rsa_key_size(bits)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return private_key, private_key.public_key()


def public_key_fingerprint(public_key: RSAPublicKey) -> str:
    """Return the lowercase hex SHA-256 fingerprint of a public key's SPKI DER."""
    spki_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki_der).hexdigest()


def save_keypair(
    private_key: RSAPrivateKey,
    private_path: str | Path,
    public_path: str | Path,
    passphrase: str,
) -> str:
    """Save an encrypted PKCS#8 private key PEM and SPKI public key PEM.

    Returns the public key's SHA-256 fingerprint.
    """
    _validate_rsa_key_size(private_key.key_size)
    if not passphrase:
        raise KeyLoadError("A non-empty passphrase is required to protect the private key.")

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    pub_key = private_key.public_key()
    pub_pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_file = Path(private_path)
    pub_file = Path(public_path)
    priv_file.parent.mkdir(parents=True, exist_ok=True)
    pub_file.parent.mkdir(parents=True, exist_ok=True)

    priv_file.write_bytes(priv_pem)
    try:
        os.chmod(priv_file, 0o600)
    except OSError:
        pass
    pub_file.write_bytes(pub_pem)

    return public_key_fingerprint(pub_key)


def load_private_key(path: str | Path, passphrase: str) -> RSAPrivateKey:
    """Load and unlock a passphrase-protected RSA private key PEM."""
    if not passphrase:
        raise KeyLoadError("Passphrase cannot be empty when unlocking a private key.")
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise KeyLoadError(f"Unable to read private key file '{path}': {exc}") from exc

    try:
        key = serialization.load_pem_private_key(raw, password=passphrase.encode("utf-8"))
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyLoadError(
            "Failed to unlock private key (wrong passphrase or malformed PEM)."
        ) from exc

    if not isinstance(key, RSAPrivateKey):
        raise KeyLoadError("Loaded key is not an RSA private key.")
    _validate_rsa_key_size(key.key_size)
    return key


def load_public_key(path: str | Path) -> RSAPublicKey:
    """Load an RSA public key PEM and enforce minimum key strength."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise KeyLoadError(f"Unable to read public key file '{path}': {exc}") from exc

    try:
        key = serialization.load_pem_public_key(raw)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise KeyLoadError("Malformed PEM public key file.") from exc

    if not isinstance(key, RSAPublicKey):
        raise KeyLoadError("Loaded key is not an RSA public key.")
    _validate_rsa_key_size(key.key_size)
    return key


def encrypt_bytes(
    plaintext: bytes,
    filename: str,
    sender_private_key: RSAPrivateKey,
    recipient_public_key: RSAPublicKey,
) -> dict[str, Any]:
    """Hybrid-encrypt and sign bytes for a single recipient, returning a JSON envelope dict."""
    _validate_rsa_key_size(sender_private_key.key_size)
    _validate_rsa_key_size(recipient_public_key.key_size)

    # Embed SHA-256(plaintext) inside the encrypted payload rather than the clear header
    # to prevent known-plaintext guessing against low-entropy documents.
    plaintext_digest = hashlib.sha256(plaintext).digest()
    inner_payload = plaintext_digest + plaintext

    dek = os.urandom(AES_KEY_BYTES)
    nonce = os.urandom(GCM_NONCE_BYTES)

    wrapped_key = recipient_public_key.encrypt(
        dek,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    header: dict[str, Any] = {
        "filename": Path(filename).name or "unnamed",
        "plaintext_size": len(plaintext),
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sender_fingerprint": public_key_fingerprint(sender_private_key.public_key()),
        "recipient_fingerprint": public_key_fingerprint(recipient_public_key),
    }

    wrapped_key_b64 = _b64_encode(wrapped_key)
    nonce_b64 = _b64_encode(nonce)
    aad = _build_aad(ENVELOPE_VERSION, EXPECTED_ALGORITHMS, header, wrapped_key_b64)

    ciphertext_and_tag = AESGCM(dek).encrypt(nonce, inner_payload, aad)
    ciphertext_b64 = _b64_encode(ciphertext_and_tag)

    signing_input = _build_signing_input(
        ENVELOPE_VERSION,
        EXPECTED_ALGORITHMS,
        header,
        wrapped_key_b64,
        nonce_b64,
        ciphertext_b64,
    )
    signature = sender_private_key.sign(
        signing_input,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=PSS_SALT_BYTES,
        ),
        hashes.SHA256(),
    )

    return {
        "version": ENVELOPE_VERSION,
        "algorithms": dict(EXPECTED_ALGORITHMS),
        "header": header,
        "wrapped_key": wrapped_key_b64,
        "nonce": nonce_b64,
        "ciphertext": ciphertext_b64,
        "signature": _b64_encode(signature),
    }


def _validate_envelope_structure(envelope: Any) -> tuple[dict[str, Any], dict[str, str]]:
    """Validate envelope schema, version, and algorithm identifiers."""
    if not isinstance(envelope, dict):
        raise IntegrityError("Envelope must be a JSON object.")

    required_top = {"version", "algorithms", "header", "wrapped_key", "nonce", "ciphertext", "signature"}
    missing = required_top - set(envelope.keys())
    if missing:
        raise IntegrityError(f"Envelope missing required fields: {sorted(missing)}")

    if envelope["version"] != ENVELOPE_VERSION:
        raise IntegrityError(f"Unsupported envelope version: {envelope['version']!r}")

    algorithms = envelope["algorithms"]
    if not isinstance(algorithms, dict) or algorithms != EXPECTED_ALGORITHMS:
        raise IntegrityError("Envelope algorithm suite does not match required security policy.")

    header = envelope["header"]
    required_header = {
        "filename",
        "plaintext_size",
        "timestamp_utc",
        "sender_fingerprint",
        "recipient_fingerprint",
    }
    if not isinstance(header, dict) or not required_header.issubset(header.keys()):
        raise IntegrityError("Envelope header is malformed or missing required fields.")

    if not isinstance(header["filename"], str) or not isinstance(header["plaintext_size"], int):
        raise IntegrityError("Envelope header fields have invalid types.")
    if header["plaintext_size"] < 0:
        raise IntegrityError("Envelope header plaintext_size cannot be negative.")
    if not isinstance(header["sender_fingerprint"], str) or not isinstance(
        header["recipient_fingerprint"], str
    ):
        raise IntegrityError("Envelope key fingerprints must be strings.")

    return header, algorithms


def decrypt_envelope(
    envelope: dict[str, Any],
    recipient_private_key: RSAPrivateKey,
    sender_public_key: RSAPublicKey,
) -> tuple[bytes, dict[str, Any]]:
    """Verify sender signature, unwrap DEK, decrypt payload, and confirm SHA-256 digest."""
    _validate_rsa_key_size(recipient_private_key.key_size)
    _validate_rsa_key_size(sender_public_key.key_size)

    header, algorithms = _validate_envelope_structure(envelope)

    # 1. Verify expected sender and recipient fingerprints before cryptographic work.
    expected_sender_fp = public_key_fingerprint(sender_public_key)
    if not hmac.compare_digest(header["sender_fingerprint"], expected_sender_fp):
        raise AuthorizationError("Sender public key does not match envelope sender_fingerprint.")

    expected_recipient_fp = public_key_fingerprint(recipient_private_key.public_key())
    if not hmac.compare_digest(header["recipient_fingerprint"], expected_recipient_fp):
        raise AuthorizationError("Recipient private key does not match envelope recipient_fingerprint.")

    wrapped_key = _b64_decode(envelope["wrapped_key"], "wrapped_key")
    nonce = _b64_decode(envelope["nonce"], "nonce")
    ciphertext_and_tag = _b64_decode(envelope["ciphertext"], "ciphertext")
    signature = _b64_decode(envelope["signature"], "signature")

    if len(nonce) != GCM_NONCE_BYTES:
        raise IntegrityError(f"Invalid GCM nonce length: expected {GCM_NONCE_BYTES} bytes.")

    # 2. Verify-then-decrypt: authenticate entire envelope with sender's RSA-PSS signature first.
    signing_input = _build_signing_input(
        envelope["version"],
        algorithms,
        header,
        envelope["wrapped_key"],
        envelope["nonce"],
        envelope["ciphertext"],
    )
    try:
        sender_public_key.verify(
            signature,
            signing_input,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=PSS_SALT_BYTES,
            ),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise IntegrityError("RSA-PSS signature verification failed; envelope may be tampered or forged.") from exc

    # 3. Unwrap the per-file 256-bit AES session key using RSA-OAEP.
    try:
        dek = recipient_private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise IntegrityError("RSA-OAEP key unwrapping failed.") from exc

    if len(dek) != AES_KEY_BYTES:
        raise IntegrityError("Unwrapped session key has unexpected length.")

    # 4. Decrypt and verify AES-256-GCM authentication tag with bound AAD.
    aad = _build_aad(envelope["version"], algorithms, header, envelope["wrapped_key"])
    try:
        inner_payload = AESGCM(dek).decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag as exc:
        raise IntegrityError("AES-256-GCM authentication tag verification failed.") from exc

    # 5. Verify embedded SHA-256 digest and declared length of recovered plaintext.
    if len(inner_payload) < SHA256_BYTES:
        raise IntegrityError("Decrypted payload is shorter than the embedded SHA-256 digest.")

    embedded_digest = inner_payload[:SHA256_BYTES]
    plaintext = inner_payload[SHA256_BYTES:]
    actual_digest = hashlib.sha256(plaintext).digest()

    if not hmac.compare_digest(actual_digest, embedded_digest):
        raise IntegrityError("Embedded SHA-256 plaintext integrity check failed.")
    if len(plaintext) != header["plaintext_size"]:
        raise IntegrityError("Recovered plaintext size does not match envelope header.")

    return plaintext, header


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    sender_private_key: RSAPrivateKey,
    recipient_public_key: RSAPublicKey,
) -> dict[str, Any]:
    """Read a file, create a signed encrypted JSON envelope, and save it to output_path."""
    src = Path(input_path)
    plaintext = src.read_bytes()
    envelope = encrypt_bytes(plaintext, src.name, sender_private_key, recipient_public_key)
    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")
    return envelope


def decrypt_file(
    envelope_path: str | Path,
    output_path: str | Path,
    recipient_private_key: RSAPrivateKey,
    sender_public_key: RSAPublicKey,
) -> dict[str, Any]:
    """Load, verify, and decrypt a JSON envelope file; writes output only if all checks pass."""
    try:
        raw_text = Path(envelope_path).read_text(encoding="utf-8")
        envelope = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"Failed to parse envelope JSON: {exc}") from exc

    plaintext, header = decrypt_envelope(envelope, recipient_private_key, sender_public_key)

    dst = Path(output_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(plaintext)
    return header


def inspect_envelope(envelope: dict[str, Any]) -> dict[str, Any]:
    """Return unverified metadata summary from a parsed envelope."""
    header, algorithms = _validate_envelope_structure(envelope)
    wrapped_key = _b64_decode(envelope["wrapped_key"], "wrapped_key")
    ciphertext = _b64_decode(envelope["ciphertext"], "ciphertext")
    signature = _b64_decode(envelope["signature"], "signature")
    return {
        "version": envelope["version"],
        "algorithms": algorithms,
        "header": header,
        "wrapped_key_bytes": len(wrapped_key),
        "ciphertext_bytes": len(ciphertext),
        "signature_bytes": len(signature),
    }


def inspect_file(envelope_path: str | Path) -> dict[str, Any]:
    """Parse and summarize an envelope file without verifying signatures."""
    try:
        envelope = json.loads(Path(envelope_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"Failed to parse envelope JSON: {exc}") from exc
    return inspect_envelope(envelope)
