"""End-to-end demonstration script for SealShare.

Generates temporary demo keys for Alice (sender) and Bob (recipient) in a
temporary directory (never leaving private keys in the repository), encrypts
examples/sample_document.txt into examples/sample_document.txt.seal.json,
inspects and decrypts it, demonstrates tamper detection, and writes a full
transcript to examples/demo_output.txt.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def run_cli(args: list[str]) -> tuple[int, str]:
    cmd = [sys.executable, "-m", "sealshare", *args]
    env = {"PYTHONPATH": str(ROOT / "src")}
    import os

    full_env = os.environ.copy()
    full_env.update(env)
    proc = subprocess.run(cmd, cwd=ROOT, env=full_env, capture_output=True, text=True)
    out = (proc.stdout + proc.stderr).strip()
    return proc.returncode, out


def main() -> None:
    sample_file = EXAMPLES / "sample_document.txt"
    envelope_file = EXAMPLES / "sample_document.txt.seal.json"
    transcript_file = EXAMPLES / "demo_output.txt"

    log: list[str] = ["=== SealShare End-to-End Demonstration ===", ""]

    with tempfile.TemporaryDirectory(prefix="sealshare_demo_") as tmp:
        tmp_path = Path(tmp)
        keys_dir = tmp_path / "keys"
        recovered_file = tmp_path / "recovered_document.txt"
        tampered_file = tmp_path / "tampered.seal.json"
        rejected_out = tmp_path / "should_not_exist.txt"

        steps = [
            (
                "1. Generate Alice's RSA-2048 key pair (temporary demo key)",
                ["keygen", "--name", "alice", "--out-dir", str(keys_dir), "--passphrase", "AliceDemo#2026"],
            ),
            (
                "2. Generate Bob's RSA-2048 key pair (temporary demo key)",
                ["keygen", "--name", "bob", "--out-dir", str(keys_dir), "--passphrase", "BobDemo#2026"],
            ),
            (
                "3. Alice encrypts and signs sample_document.txt for Bob",
                [
                    "encrypt",
                    str(sample_file),
                    "--sender-key",
                    str(keys_dir / "alice.priv.pem"),
                    "--recipient-pub",
                    str(keys_dir / "bob.pub.pem"),
                    "-o",
                    str(envelope_file),
                    "--passphrase",
                    "AliceDemo#2026",
                ],
            ),
            (
                "4. Inspect the resulting JSON envelope without private keys",
                ["inspect", str(envelope_file)],
            ),
            (
                "5. Bob verifies Alice's signature and decrypts the envelope",
                [
                    "decrypt",
                    str(envelope_file),
                    "--recipient-key",
                    str(keys_dir / "bob.priv.pem"),
                    "--sender-pub",
                    str(keys_dir / "alice.pub.pem"),
                    "-o",
                    str(recovered_file),
                    "--passphrase",
                    "BobDemo#2026",
                ],
            ),
        ]

        for title, args in steps:
            rc, out = run_cli(args)
            clean_out = out.replace(str(tmp_path), "<temp_dir>").replace(str(ROOT), ".")
            log.append(f"--- {title} ---")
            log.append(f"Exit code: {rc}")
            log.append(clean_out)
            log.append("")
            assert rc == 0, f"Step failed: {title}\n{out}"

        matches = recovered_file.read_bytes() == sample_file.read_bytes()
        log.append(f"Byte-for-byte match check: {'PASS' if matches else 'FAIL'}")
        log.append("")
        assert matches

        # Demonstrate tamper rejection
        doc = json.loads(envelope_file.read_text(encoding="utf-8"))
        doc["header"]["filename"] = "tampered_name.exe"
        tampered_file.write_text(json.dumps(doc, indent=2), encoding="utf-8")

        rc, out = run_cli(
            [
                "decrypt",
                str(tampered_file),
                "--recipient-key",
                str(keys_dir / "bob.priv.pem"),
                "--sender-pub",
                str(keys_dir / "alice.pub.pem"),
                "-o",
                str(rejected_out),
                "--passphrase",
                "BobDemo#2026",
            ]
        )
        log.append("--- 6. Negative demo: Tampered header filename is rejected ---")
        log.append(f"Exit code: {rc} (expected 2)")
        log.append(out)
        log.append(f"Output file created on failure: {rejected_out.exists()} (expected False)")
        assert rc == 2 and not rejected_out.exists()

    transcript = "\n".join(log) + "\n"
    transcript_file.write_text(transcript, encoding="utf-8")
    print(transcript)


if __name__ == "__main__":
    main()
