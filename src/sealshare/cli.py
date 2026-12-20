"""Command-line interface for SealShare."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from . import __version__
from .crypto import (
    DEFAULT_RSA_BITS,
    AuthorizationError,
    IntegrityError,
    KeyLoadError,
    SealShareError,
    decrypt_file,
    encrypt_file,
    generate_keypair,
    inspect_file,
    load_private_key,
    load_public_key,
    save_keypair,
)

EXIT_OK = 0
EXIT_USAGE = 1
EXIT_SECURITY = 2


def _resolve_passphrase(cli_value: str | None, prompt: str, confirm: bool = False) -> str:
    """Resolve passphrase from CLI option, environment variable, or hidden prompt."""
    if cli_value is not None:
        return cli_value
    env_pass = os.environ.get("SEALSHARE_PASSPHRASE")
    if env_pass:
        return env_pass
    first = getpass.getpass(prompt)
    if confirm:
        second = getpass.getpass("Confirm passphrase: ")
        if first != second:
            raise KeyLoadError("Passphrases do not match.")
    return first


def _cmd_keygen(args: argparse.Namespace) -> int:
    key_dir = Path(args.out_dir)
    priv_path = key_dir / f"{args.name}.priv.pem"
    pub_path = key_dir / f"{args.name}.pub.pem"

    passphrase = _resolve_passphrase(
        args.passphrase,
        prompt=f"Enter passphrase for '{args.name}' private key: ",
        confirm=True,
    )
    priv_key, _ = generate_keypair(bits=args.bits)
    fingerprint = save_keypair(priv_key, priv_path, pub_path, passphrase)

    print(f"Generated RSA-{args.bits} key pair for '{args.name}'")
    print(f"  Private key : {priv_path}")
    print(f"  Public key  : {pub_path}")
    print(f"  Fingerprint : {fingerprint}")
    return EXIT_OK


def _cmd_encrypt(args: argparse.Namespace) -> int:
    passphrase = _resolve_passphrase(
        args.passphrase,
        prompt="Enter sender private key passphrase: ",
    )
    sender_priv = load_private_key(args.sender_key, passphrase)
    recipient_pub = load_public_key(args.recipient_pub)

    input_path = Path(args.input)
    output_path = Path(args.output) if args.output else Path(f"{args.input}.seal.json")
    envelope = encrypt_file(input_path, output_path, sender_priv, recipient_pub)

    print(f"Encrypted and signed: {input_path.name} -> {output_path}")
    print(f"  Plaintext size : {envelope['header']['plaintext_size']} bytes")
    print(f"  Sender FP      : {envelope['header']['sender_fingerprint'][:16]}...")
    print(f"  Recipient FP   : {envelope['header']['recipient_fingerprint'][:16]}...")
    print(f"  Timestamp UTC  : {envelope['header']['timestamp_utc']}")
    return EXIT_OK


def _cmd_decrypt(args: argparse.Namespace) -> int:
    passphrase = _resolve_passphrase(
        args.passphrase,
        prompt="Enter recipient private key passphrase: ",
    )
    recipient_priv = load_private_key(args.recipient_key, passphrase)
    sender_pub = load_public_key(args.sender_pub)

    header = decrypt_file(args.input, args.output, recipient_priv, sender_pub)

    print(f"Verified and decrypted -> {args.output}")
    print(f"  Original name  : {header['filename']}")
    print(f"  Plaintext size : {header['plaintext_size']} bytes")
    print(f"  Sender FP      : {header['sender_fingerprint'][:16]}...")
    print(f"  Timestamp UTC  : {header['timestamp_utc']}")
    return EXIT_OK


def _cmd_inspect(args: argparse.Namespace) -> int:
    info = inspect_file(args.input)
    header = info["header"]
    alg = info["algorithms"]

    print(f"Envelope: {args.input} (NOTE: metadata is UNVERIFIED until decrypted)")
    print(f"  Version        : {info['version']}")
    print(f"  Algorithms     : {alg['cipher']} | {alg['key_wrap']} | {alg['signature']} | {alg['hash']}")
    print(f"  Filename       : {header['filename']}")
    print(f"  Plaintext size : {header['plaintext_size']} bytes")
    print(f"  Timestamp UTC  : {header['timestamp_utc']}")
    print(f"  Sender FP      : {header['sender_fingerprint']}")
    print(f"  Recipient FP   : {header['recipient_fingerprint']}")
    print(
        f"  Field sizes    : wrapped_key={info['wrapped_key_bytes']} B, "
        f"ciphertext+tag={info['ciphertext_bytes']} B, signature={info['signature_bytes']} B"
    )
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    default_bits = int(os.environ.get("SEALSHARE_KEY_BITS", str(DEFAULT_RSA_BITS)))
    default_key_dir = os.environ.get("SEALSHARE_KEY_DIR", "keys")

    parser = argparse.ArgumentParser(
        prog="sealshare",
        description="SealShare: simple hybrid-encrypted and signed file sharing CLI.",
    )
    parser.add_argument("--version", action="version", version=f"sealshare {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_key = sub.add_parser("keygen", help="Generate a passphrase-protected RSA key pair.")
    p_key.add_argument("--name", required=True, help="Key owner label (e.g. alice, bob).")
    p_key.add_argument("--out-dir", default=default_key_dir, help="Output directory for PEM files.")
    p_key.add_argument("--bits", type=int, default=default_bits, help="RSA key size (>= 2048).")
    p_key.add_argument("--passphrase", default=None, help="Private key passphrase (for scripts/tests).")
    p_key.set_defaults(func=_cmd_keygen)

    # encrypt
    p_enc = sub.add_parser("encrypt", help="Encrypt and sign a file for one recipient.")
    p_enc.add_argument("input", help="Path to plaintext file.")
    p_enc.add_argument("--sender-key", required=True, help="Sender private key PEM.")
    p_enc.add_argument("--recipient-pub", required=True, help="Recipient public key PEM.")
    p_enc.add_argument("-o", "--output", default=None, help="Output .seal.json path.")
    p_enc.add_argument("--passphrase", default=None, help="Sender private key passphrase.")
    p_enc.set_defaults(func=_cmd_encrypt)

    # decrypt
    p_dec = sub.add_parser("decrypt", help="Verify signature and decrypt a .seal.json envelope.")
    p_dec.add_argument("input", help="Path to .seal.json envelope.")
    p_dec.add_argument("--recipient-key", required=True, help="Recipient private key PEM.")
    p_dec.add_argument("--sender-pub", required=True, help="Trusted sender public key PEM.")
    p_dec.add_argument("-o", "--output", required=True, help="Output path for recovered plaintext.")
    p_dec.add_argument("--passphrase", default=None, help="Recipient private key passphrase.")
    p_dec.set_defaults(func=_cmd_decrypt)

    # inspect
    p_ins = sub.add_parser("inspect", help="Display unverified metadata inside an envelope.")
    p_ins.add_argument("input", help="Path to .seal.json envelope.")
    p_ins.set_defaults(func=_cmd_inspect)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (KeyLoadError, AuthorizationError, IntegrityError) as exc:
        print(f"REJECTED ({type(exc).__name__}): {exc}", file=sys.stderr)
        return EXIT_SECURITY
    except SealShareError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_SECURITY
    except OSError as exc:
        print(f"I/O ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
