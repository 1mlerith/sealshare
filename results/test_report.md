# SealShare Test Execution Report

- **Generated (UTC):** 2026-12-20 05:49:37 UTC
- **Command:** `python -m pytest -v --junitxml=results/junit_report.xml`
- **Summary:** **27/27 passed** (0 failed, 0 errors, 0 skipped)

| ID | Category | Test Scenario | Expected Result | Actual Result | Status |
|---|---|---|---|---|---|
| C01 | CLI workflow | CLI keygen -> encrypt -> inspect -> decrypt | Exit code 0; decrypted file matches source | Matched expected behavior (650.0 ms) | **PASS** |
| C02 | CLI security | CLI decrypt on tampered envelope | Exit code 2 (EXIT_SECURITY); no output written | Matched expected behavior (893.0 ms) | **PASS** |
| C03 | CLI security | CLI encrypt with wrong private key passphrase | Exit code 2 (EXIT_SECURITY) | Matched expected behavior (282.0 ms) | **PASS** |
| T01 | Normal functionality | Encrypt & decrypt 0-byte file | Recovers exact 0-byte file and header | Matched expected behavior (163.0 ms) | **PASS** |
| T02 | Normal functionality | UTF-8 text file round-trip on disk | Recovered file matches original bytes | Matched expected behavior (77.0 ms) | **PASS** |
| T03 | Normal functionality | 256 KiB random binary round-trip | Recovered binary matches bit-for-bit | Matched expected behavior (29.0 ms) | **PASS** |
| T04 | Normal functionality | Encrypt identical plaintext twice | Unique nonce, wrapped key, ciphertext, signature | Matched expected behavior (9.0 ms) | **PASS** |
| T05 | Normal functionality | End-to-end encryption using RSA-3072 | Recovers exact plaintext with 3072-bit keys | Matched expected behavior (1005.0 ms) | **PASS** |
| T06 | Normal functionality | Save/load encrypted PEM keys & fingerprint | Encrypted PKCS#8 PEM reloads with identical SHA-256 FP | Matched expected behavior (185.0 ms) | **PASS** |
| T07 | Normal functionality | Inspect envelope without private key | Displays version, algorithms, header, field sizes | Matched expected behavior (52.0 ms) | **PASS** |
| S01 | Wrong credentials | Unlock private key with wrong passphrase | Rejected with KeyLoadError | Matched expected behavior (266.0 ms) | **PASS** |
| S02 | Wrong credentials | Save or load private key with empty passphrase | Rejected with KeyLoadError | Matched expected behavior (15.0 ms) | **PASS** |
| S03 | Wrong key / access | Eve decrypts envelope addressed to Bob | Rejected with AuthorizationError | Matched expected behavior (9.0 ms) | **PASS** |
| S04 | Wrong key / access | Bob verifies Alice's envelope using Eve's pubkey | Rejected with AuthorizationError | Matched expected behavior (2.0 ms) | **PASS** |
| S05 | Data tampering | 1-bit flip in ciphertext payload | Rejected with IntegrityError | Matched expected behavior (3.0 ms) | **PASS** |
| S06 | Tag tampering | 1-bit flip in trailing 16-byte GCM tag | Rejected with IntegrityError | Matched expected behavior (3.0 ms) | **PASS** |
| S07 | Data tampering | 1-bit flip in 96-bit GCM nonce | Rejected with IntegrityError | Matched expected behavior (31.0 ms) | **PASS** |
| S08 | Data tampering | 1-bit flip in RSA-OAEP wrapped DEK | Rejected with IntegrityError | Matched expected behavior (2.0 ms) | **PASS** |
| S09 | Signature tampering | 1-bit flip in RSA-PSS signature | Rejected with IntegrityError | Matched expected behavior (5.0 ms) | **PASS** |
| S10 | Metadata tampering | Modify filename in JSON header after signing | Rejected with IntegrityError | Matched expected behavior (18.0 ms) | **PASS** |
| S11 | Data tampering | Truncate last 8 bytes of ciphertext | Rejected with IntegrityError | Matched expected behavior (3.0 ms) | **PASS** |
| S12 | Application threat | Eve strips signature, swaps sender FP, re-signs | Rejected by AuthorizationError and GCM AAD IntegrityError | Matched expected behavior (4.0 ms) | **PASS** |
| S13 | Defense in depth | Tampered ciphertext validly re-signed by sender | AES-256-GCM independently raises IntegrityError | Matched expected behavior (3.0 ms) | **PASS** |
| S14 | Application threat | Alter cipher field to AES-128-ECB | Rejected with IntegrityError (policy mismatch) | Matched expected behavior (2.0 ms) | **PASS** |
| S15 | Application threat | Generate or load weak RSA-1024 key | Rejected with KeyLoadError (< 2048 bits) | Matched expected behavior (153.0 ms) | **PASS** |
| S16 | Robustness | Parse corrupt JSON or incomplete envelope | Rejected with IntegrityError | Matched expected behavior (94.0 ms) | **PASS** |
| S17 | Fail-closed output | Tampered envelope passed to decrypt_file | Rejected with IntegrityError; no output file created | Matched expected behavior (94.0 ms) | **PASS** |
