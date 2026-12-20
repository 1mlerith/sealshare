# SealShare — Simple Authenticated Hybrid File Encryption CLI

| Field | Detail |
|---|---|
| **Course** | Cryptography and Information Security (`MKL1304132`), University of Mataram |
| **Assignment** | Individual Final Project (RTM) — Topic 3: Secure File Sharing System |
| **Student** | Made Agastya Devanantha Dharmawan (`F1D02410071`) |
| **Release Tag** | `v1.0.0` |
| **Repository** | `https://github.com/1mlerith/sealshare` |

SealShare is a lightweight Python command-line utility for exchanging files across untrusted channels (email attachments, shared cloud folders, USB drives) using a single self-describing JSON envelope (`.seal.json`). It combines **AES-256-GCM**, **RSA-OAEP-SHA256**, **RSA-PSS-SHA256**, **SHA-256**, and **PKCS#8 PBES2** private-key encryption while keeping the entire core implementation to two compact source files (`crypto.py` and `cli.py`).

![SealShare Architecture](docs/architecture.png)

---

## Table of Contents

1. [Project Objectives](#1-project-objectives)
2. [Key Features](#2-key-features)
3. [Cryptographic Mechanisms & Parameters](#3-cryptographic-mechanisms--parameters)
4. [Architecture & Envelope Format](#4-architecture--envelope-format)
5. [Threat Model](#5-threat-model)
6. [Prerequisites & Installation](#6-prerequisites--installation)
7. [Configuration](#7-configuration)
8. [User Manual](#8-user-manual)
9. [Testing & Benchmark Evidence](#9-testing--benchmark-evidence)
10. [Known Limitations](#10-known-limitations)
11. [Academic Integrity & AI-Assistance Disclosure](#11-academic-integrity--ai-assistance-disclosure)

---

## 1. Project Objectives

- **Confidentiality:** Ensure only the holder of the intended recipient's RSA private key can recover the file content.
- **Integrity & Tamper Detection:** Detect single-bit edits, truncation, or metadata modifications anywhere in the envelope.
- **Sender Authentication:** Verify the sender's identity via an RSA-PSS digital signature before decryption begins.
- **Key Protection at Rest:** Store RSA private keys strictly in passphrase-encrypted PKCS#8 PEM format and enforce a minimum 2048-bit key size.
- **Auditability & Simplicity:** Favor a readable JSON envelope and minimal codebase over complex custom binary streaming protocols so every cryptographic step can be inspected directly.

## 2. Key Features

- Four intuitive CLI subcommands: `keygen`, `encrypt`, `decrypt`, and `inspect`.
- Single-recipient hybrid encryption backed exclusively by OpenSSL via the Python `cryptography` library (no hand-rolled primitives).
- **Verify-then-decrypt** execution order with dual integrity layers (RSA-PSS over the full envelope + AES-256-GCM with header/wrapped-key AAD + embedded SHA-256 plaintext digest).
- **Fail-closed output:** Decrypted bytes are written to disk only after every check passes; failed runs leave no output file behind.
- Deterministic CLI exit codes (`0` success, `1` I/O or usage error, `2` security rejection).

## 3. Cryptographic Mechanisms & Parameters

| Security Role | Algorithm / Standard | Concrete Parameters | Implementation |
|---|---|---|---|
| Bulk authenticated encryption | **AES-256-GCM** (NIST SP 800-38D) | Random 256-bit DEK per file; random 96-bit nonce; 128-bit auth tag; AAD = canonical `{version, algorithms, header, wrapped_key}` | `cryptography` (`AESGCM`) |
| Symmetric key transport | **RSA-OAEP** (RFC 8017) | RSA-2048 default (optional RSA-3072, `< 2048` rejected), `e = 65537`, SHA-256 + MGF1-SHA-256 | `cryptography` (`padding.OAEP`) |
| Sender digital signature | **RSA-PSS** (RFC 8017) | SHA-256 + MGF1-SHA-256, `salt_length = 32` bytes, domain prefix `SEALSHARE-ENV-V1\n` | `cryptography` (`padding.PSS`) |
| Fingerprints & inner digest | **SHA-256** (FIPS 180-4) | 64-hex SPKI DER public-key fingerprints; 32-byte digest prepended to plaintext *inside* AES-GCM | Python `hashlib` |
| Private key encryption at rest | **PKCS#8 PBES2** (RFC 8018) | OpenSSL `BestAvailableEncryption` (PBKDF2-HMAC-SHA256 + AES-256-CBC); empty passphrases refused | `cryptography` (`serialization`) |
| Randomness source | **OS CSPRNG** | `os.urandom(32)` for DEK; `os.urandom(12)` for GCM nonce | Python `os.urandom` |

**Nonce & Key Reuse Policy:** Every `encrypt` call draws an independent 256-bit DEK and an independent 96-bit nonce from `os.urandom`. Because a DEK is never reused across files, GCM nonce collision under the same key cannot occur during normal operation.

**Plaintext Hash Placement:** `SHA-256(plaintext)` is prepended to the plaintext *inside* the AES-256-GCM ciphertext rather than stored in the cleartext `header`. This avoids leaking a known-plaintext confirmation oracle for low-entropy files while still providing an explicit post-decryption digest verification.

## 4. Architecture & Envelope Format

```
sealshare/
├── src/sealshare/
│   ├── __init__.py       # Package version and public API exports
│   ├── __main__.py       # Enables `python -m sealshare`
│   ├── crypto.py         # Key management, hybrid encrypt/sign, verify/decrypt (~280 LOC)
│   └── cli.py            # Argument parser and 4 CLI subcommands (~190 LOC)
├── tests/
│   ├── test_functional.py  # T01-T07 normal operation tests
│   ├── test_security.py    # S01-S17 negative & adversarial security tests
│   ├── test_cli.py         # C01-C03 end-to-end CLI & exit code tests
│   ├── make_report.py      # Runs pytest and generates results/test_report.md
│   └── benchmark.py        # Multi-size RSA-2048/3072 latency & throughput benchmark
├── results/              # Recorded test logs, JUnit XML, CSV/JSON metrics, chart
├── docs/                 # Architecture diagram & generator script
└── examples/             # Sample plaintext, .seal.json envelope, demo script & log
```

### `.seal.json` Envelope Schema

```json
{
  "version": "1.0",
  "algorithms": {
    "cipher": "AES-256-GCM",
    "key_wrap": "RSA-OAEP-SHA256",
    "signature": "RSA-PSS-SHA256",
    "hash": "SHA-256"
  },
  "header": {
    "filename": "sample_document.txt",
    "plaintext_size": 337,
    "timestamp_utc": "2026-12-20T05:51:02Z",
    "sender_fingerprint": "<64-char SHA-256 hex>",
    "recipient_fingerprint": "<64-char SHA-256 hex>"
  },
  "wrapped_key": "<Base64 RSA-OAEP(DEK)>",
  "nonce": "<Base64 96-bit nonce>",
  "ciphertext": "<Base64 AES-256-GCM(SHA-256(M) || M) || 16-byte tag>",
  "signature": "<Base64 RSA-PSS(SEALSHARE-ENV-V1\\n || canonical JSON)>"
}
```

## 5. Threat Model

**In-Scope Adversaries:**
- *Passive eavesdropper* capturing `.seal.json` envelopes in transit or on shared storage.
- *Active tamperer* altering ciphertext, GCM tag, nonce, wrapped key, header metadata (`filename`, `timestamp_utc`), or algorithm identifiers.
- *Impersonator / unauthorized third party* attempting decryption with the wrong key, forging a sender identity, or stripping and replacing an envelope's signature.
- *Offline key thief* copying an encrypted `.priv.pem` file without knowing its passphrase.

**Out-of-Scope Threats:**
- Compromised endpoints (malware/keyloggers reading plaintext or passphrases in RAM).
- Unverified out-of-band public-key exchange (users must verify SHA-256 key fingerprints manually).
- Hardware or OS-level side channels beyond OpenSSL's constant-time implementations.

## 6. Prerequisites & Installation

- **Python:** 3.10 or newer (tested on Python 3.13.9, Windows 11)
- **Packages:** `cryptography>=42.0.0` (plus `pytest` and `matplotlib` for running tests/benchmarks)

```bash
git clone https://github.com/1mlerith/sealshare.git
cd sealshare
python -m pip install -r requirements.txt
python -m pip install -e .
```

You can invoke the tool either via `sealshare ...` (after `pip install -e .`) or without installation via `PYTHONPATH=src python -m sealshare ...` (on Windows PowerShell: `$env:PYTHONPATH="src"; python -m sealshare ...`).

## 7. Configuration

SealShare works out of the box with no configuration file. Optional defaults can be supplied via environment variables (see [`.env.example`](.env.example); never commit a real `.env` file or `*.priv.pem` key):

| Variable | Default | Description |
|---|---|---|
| `SEALSHARE_KEY_BITS` | `2048` | Default RSA modulus size for `keygen` (`>= 2048`) |
| `SEALSHARE_KEY_DIR` | `keys` | Default output folder for generated PEM files |
| `SEALSHARE_PASSPHRASE` | *(unset)* | Optional passphrase fallback for non-interactive automation; omit to use hidden `getpass` prompts |

## 8. User Manual

### Step 1: Generate Key Pairs

```bash
# Alice (sender)
sealshare keygen --name alice --out-dir keys
# Bob (recipient; optionally choose 3072-bit RSA)
sealshare keygen --name bob --out-dir keys --bits 3072
```

Share `alice.pub.pem` and `bob.pub.pem` with each other and verify their printed 64-character SHA-256 fingerprints over a separate trusted channel. Keep `*.priv.pem` private.

### Step 2: Encrypt and Sign a File (Sender)

```bash
sealshare encrypt examples/sample_document.txt \
  --sender-key keys/alice.priv.pem \
  --recipient-pub keys/bob.pub.pem \
  -o sample_document.txt.seal.json
```

### Step 3: Inspect Envelope Metadata (Optional, No Private Key Needed)

```bash
sealshare inspect sample_document.txt.seal.json
```

> **Note:** `inspect` displays cleartext envelope fields without verifying the RSA-PSS signature. Always run `decrypt` with a trusted sender public key before acting on the contents.

### Step 4: Verify and Decrypt (Recipient)

```bash
sealshare decrypt sample_document.txt.seal.json \
  --recipient-key keys/bob.priv.pem \
  --sender-pub keys/alice.pub.pem \
  -o recovered_document.txt
```

### Exit Codes & Rejection Errors

| Exit Code | Exception Class | Meaning |
|---|---|---|
| `0` | — | Command completed and all cryptographic checks passed |
| `1` | `OSError` / CLI usage | Missing input path or invalid CLI arguments |
| `2` | `KeyLoadError` | Wrong passphrase, empty passphrase, corrupt PEM, or weak `< 2048`-bit key |
| `2` | `AuthorizationError` | Sender public key or recipient private key fingerprint mismatch |
| `2` | `IntegrityError` | Invalid RSA-PSS signature, GCM tag/AAD failure, inner SHA-256 mismatch, or policy tamper |

Run the scripted end-to-end demo to see all commands (including a live tamper-rejection test) in action:

```bash
python examples/run_demo.py
```

A recorded transcript is saved in [`examples/demo_output.txt`](examples/demo_output.txt).

## 9. Testing & Benchmark Evidence

### Functional & Security Verification (`27/27 Passed`)

Reproduce the complete test suite and regenerate the structured evidence report:

```bash
python tests/make_report.py
```

| Test Group | Count | Coverage Summary | Status |
|---|---|---|---|
| Functional (`T01–T07`) | 7 | 0-byte, UTF-8, 256 KiB binary, semantic randomness, RSA-3072, PEM persistence, `inspect` | **7/7 PASS** |
| Credentials & Access (`S01–S04`) | 4 | Wrong/empty passphrase, unauthorized recipient, wrong sender public key | **4/4 PASS** |
| Tampering (`S05–S11`) | 7 | Bit flips in ciphertext, GCM tag, nonce, wrapped key, signature, header filename; truncation | **7/7 PASS** |
| App Threats & Policy (`S12–S17`) | 6 | Signature stripping/impersonation, GCM defense-in-depth, downgrade, RSA-1024 rejection, bad JSON, fail-closed disk output | **6/6 PASS** |
| CLI Integration (`C01–C03`) | 3 | Full CLI workflow (`0`), tampered envelope rejection (`2`), wrong passphrase (`2`) | **3/3 PASS** |

Full evidence files: [`results/test_report.md`](results/test_report.md), [`results/test_output.txt`](results/test_output.txt), and [`results/junit_report.xml`](results/junit_report.xml).

### Performance Benchmarks

Reproduce the multi-size benchmarks (1 warm-up + 10 measured repetitions per payload size):

```bash
python tests/benchmark.py
```

**Test Environment:** AMD Ryzen 9 7940HS (16 logical cores), 31.3 GiB RAM, Windows 11, Python 3.13.9, `cryptography` 51.0.1.

- **Key generation (median of 5 runs):** RSA-2048 = `41.77 ms`; RSA-3072 = `136.42 ms`.

| File Size | RSA-2048 Enc (ms) | RSA-2048 Dec (ms) | RSA-2048 Throughput (Enc / Dec) | RSA-3072 Enc (ms) | RSA-3072 Dec (ms) | Envelope Size (RSA-2048) |
|---|---:|---:|---:|---:|---:|---:|
| 1 KiB | 0.35 | 0.32 | 2.8 / 3.0 MiB/s | 0.80 | 0.78 | 2,693 B (2.63×) |
| 100 KiB | 1.00 | 0.92 | 97.5 / 105.6 MiB/s | 1.46 | 1.39 | 137,865 B (1.35×) |
| 1 MiB | 8.74 | 8.68 | 114.5 / 115.2 MiB/s | 8.83 | 8.42 | 1,399,435 B (1.33×) |
| 10 MiB | 78.93 | 74.90 | 126.7 / 133.5 MiB/s | 75.88 | 73.44 | 13,982,349 B (1.33×) |
| 25 MiB | 187.65 | 180.88 | 133.2 / 138.2 MiB/s | 186.99 | 179.76 | 34,953,869 B (1.33×) |

![Benchmark Results](results/benchmark_chart.png)

Raw measurements: [`results/benchmark_results.csv`](results/benchmark_results.csv) and [`results/benchmark_results.json`](results/benchmark_results.json).

## 10. Known Limitations

1. **In-Memory Processing (No Streaming):** Whole files are loaded into RAM for AES-GCM encryption and Base64 JSON serialization, making SealShare best suited for small-to-medium documents (up to tens of megabytes) rather than multi-gigabyte archives.
2. **Base64 Storage Overhead:** Encoding binary ciphertext inside JSON inflates file size by approximately `33.3%` (`1.33×`) and bounds end-to-end throughput to ~`133–139 MiB/s` compared to raw binary AES-NI streams.
3. **Stateless Envelopes (No Built-in Replay Database):** Envelopes include a signed `timestamp_utc` field for freshness inspection, but SealShare intentionally omits a persistent local replay ledger to remain stateless; duplicate redelivery protection is left to the transport or workflow layer.
4. **Manual Key Distribution & No Revocation:** Trust relies on out-of-band public-key fingerprint verification rather than a CA/PKI or certificate revocation list (CRL).
5. **No Forward Secrecy & Classical RSA:** Compromise of a recipient's private key and passphrase allows decryption of previously captured envelopes, and RSA is not quantum-resistant (future work could adopt NIST FIPS 203 ML-KEM).
6. **Cleartext Header Metadata:** `filename`, `plaintext_size`, `timestamp_utc`, and key fingerprints are integrity-protected (signed + AAD) but visible to observers inspecting the JSON file.

## 11. Academic Integrity & AI-Assistance Disclosure

In accordance with the Cryptography and Information Security course rules (RTM Section 11), I disclose that an AI coding assistant was utilized during this project to assist with drafting code modules, automated tests, diagram scripts, documentation, and language polishing. I reviewed, executed, and verified all source code, test outcomes, benchmark runs, and cited standards locally on my own machine. Every quantitative result in `results/` and the accompanying conference paper reflects genuine measurements produced by running the repository scripts directly.
