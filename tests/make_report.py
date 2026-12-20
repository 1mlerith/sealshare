"""Run pytest and produce structured test evidence in results/test_output.txt and results/test_report.md."""

from __future__ import annotations

import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "results"

TEST_META: dict[str, tuple[str, str, str, str]] = {
    # test_name -> (ID, Category, Scenario, Expected Result)
    "test_t01_empty_file_roundtrip": ("T01", "Normal functionality", "Encrypt & decrypt 0-byte file", "Recovers exact 0-byte file and header"),
    "test_t02_utf8_text_roundtrip": ("T02", "Normal functionality", "UTF-8 text file round-trip on disk", "Recovered file matches original bytes"),
    "test_t03_binary_payload_roundtrip": ("T03", "Normal functionality", "256 KiB random binary round-trip", "Recovered binary matches bit-for-bit"),
    "test_t04_probabilistic_encryption": ("T04", "Normal functionality", "Encrypt identical plaintext twice", "Unique nonce, wrapped key, ciphertext, signature"),
    "test_t05_rsa_3072_support": ("T05", "Normal functionality", "End-to-end encryption using RSA-3072", "Recovers exact plaintext with 3072-bit keys"),
    "test_t06_key_persistence_and_fingerprint": ("T06", "Normal functionality", "Save/load encrypted PEM keys & fingerprint", "Encrypted PKCS#8 PEM reloads with identical SHA-256 FP"),
    "test_t07_inspect_envelope_metadata": ("T07", "Normal functionality", "Inspect envelope without private key", "Displays version, algorithms, header, field sizes"),
    "test_s01_wrong_private_key_passphrase": ("S01", "Wrong credentials", "Unlock private key with wrong passphrase", "Rejected with KeyLoadError"),
    "test_s02_empty_passphrase_rejected": ("S02", "Wrong credentials", "Save or load private key with empty passphrase", "Rejected with KeyLoadError"),
    "test_s03_unauthorized_recipient_rejected": ("S03", "Wrong key / access", "Eve decrypts envelope addressed to Bob", "Rejected with AuthorizationError"),
    "test_s04_wrong_sender_public_key_rejected": ("S04", "Wrong key / access", "Bob verifies Alice's envelope using Eve's pubkey", "Rejected with AuthorizationError"),
    "test_s05_ciphertext_bit_flip_detected": ("S05", "Data tampering", "1-bit flip in ciphertext payload", "Rejected with IntegrityError"),
    "test_s06_gcm_tag_bit_flip_detected": ("S06", "Tag tampering", "1-bit flip in trailing 16-byte GCM tag", "Rejected with IntegrityError"),
    "test_s07_nonce_tampering_detected": ("S07", "Data tampering", "1-bit flip in 96-bit GCM nonce", "Rejected with IntegrityError"),
    "test_s08_wrapped_key_tampering_detected": ("S08", "Data tampering", "1-bit flip in RSA-OAEP wrapped DEK", "Rejected with IntegrityError"),
    "test_s09_signature_tampering_detected": ("S09", "Signature tampering", "1-bit flip in RSA-PSS signature", "Rejected with IntegrityError"),
    "test_s10_header_filename_tampering_detected": ("S10", "Metadata tampering", "Modify filename in JSON header after signing", "Rejected with IntegrityError"),
    "test_s11_truncated_ciphertext_detected": ("S11", "Data tampering", "Truncate last 8 bytes of ciphertext", "Rejected with IntegrityError"),
    "test_s12_signature_stripping_and_impersonation_blocked": ("S12", "Application threat", "Eve strips signature, swaps sender FP, re-signs", "Rejected by AuthorizationError and GCM AAD IntegrityError"),
    "test_s13_defense_in_depth_gcm_catches_resigned_tampered_ciphertext": ("S13", "Defense in depth", "Tampered ciphertext validly re-signed by sender", "AES-256-GCM independently raises IntegrityError"),
    "test_s14_algorithm_downgrade_rejected": ("S14", "Application threat", "Alter cipher field to AES-128-ECB", "Rejected with IntegrityError (policy mismatch)"),
    "test_s15_weak_rsa_1024_key_rejected": ("S15", "Application threat", "Generate or load weak RSA-1024 key", "Rejected with KeyLoadError (< 2048 bits)"),
    "test_s16_malformed_json_and_missing_fields_rejected": ("S16", "Robustness", "Parse corrupt JSON or incomplete envelope", "Rejected with IntegrityError"),
    "test_s17_fail_closed_leaves_no_output_file": ("S17", "Fail-closed output", "Tampered envelope passed to decrypt_file", "Rejected with IntegrityError; no output file created"),
    "test_c01_cli_full_workflow": ("C01", "CLI workflow", "CLI keygen -> encrypt -> inspect -> decrypt", "Exit code 0; decrypted file matches source"),
    "test_c02_cli_rejects_tampered_envelope": ("C02", "CLI security", "CLI decrypt on tampered envelope", "Exit code 2 (EXIT_SECURITY); no output written"),
    "test_c03_cli_rejects_wrong_passphrase": ("C03", "CLI security", "CLI encrypt with wrong private key passphrase", "Exit code 2 (EXIT_SECURITY)"),
}


def main() -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    junit_path = RESULTS / "junit_report.xml"
    raw_out_path = RESULTS / "test_output.txt"
    report_md_path = RESULTS / "test_report.md"

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-v",
        f"--junitxml={junit_path}",
    ]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    combined = proc.stdout + ("\n" + proc.stderr if proc.stderr else "")
    raw_out_path.write_text(combined, encoding="utf-8")
    print(combined)

    if proc.returncode != 0:
        raise SystemExit(proc.returncode)

    tree = ET.parse(junit_path)
    suite = tree.find("testsuite")
    if suite is None:
        suite = tree.getroot()

    total = int(suite.attrib.get("tests", "0"))
    failures = int(suite.attrib.get("failures", "0"))
    errors = int(suite.attrib.get("errors", "0"))
    skipped = int(suite.attrib.get("skipped", "0"))
    passed = total - failures - errors - skipped

    lines = [
        "# SealShare Test Execution Report",
        "",
        f"- **Generated (UTC):** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- **Command:** `python -m pytest -v --junitxml=results/junit_report.xml`",
        f"- **Summary:** **{passed}/{total} passed** ({failures} failed, {errors} errors, {skipped} skipped)",
        "",
        "| ID | Category | Test Scenario | Expected Result | Actual Result | Status |",
        "|---|---|---|---|---|---|",
    ]

    for tc in suite.findall("testcase"):
        name = tc.attrib["name"]
        duration_ms = float(tc.attrib.get("time", "0")) * 1000.0
        tid, cat, scenario, expected = TEST_META.get(
            name, (name, "Other", name, "Passes assertion")
        )
        fail = tc.find("failure")
        err = tc.find("error")
        if fail is not None or err is not None:
            status = "FAIL"
            actual = (fail.attrib.get("message") if fail is not None else err.attrib.get("message", "Error"))
        else:
            status = "PASS"
            actual = f"Matched expected behavior ({duration_ms:.1f} ms)"
        lines.append(f"| {tid} | {cat} | {scenario} | {expected} | {actual} | **{status}** |")

    report_md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {report_md_path}")


if __name__ == "__main__":
    main()
