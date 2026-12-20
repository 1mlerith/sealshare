"""End-to-end CLI tests (C01-C03) verifying commands and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

from sealshare.cli import EXIT_OK, EXIT_SECURITY, main


def test_c01_cli_full_workflow(tmp_path: Path, capsys):
    """C01: keygen -> encrypt -> inspect -> decrypt succeeds with exit code 0."""
    keys = tmp_path / "keys"
    assert (
        main(["keygen", "--name", "alice", "--out-dir", str(keys), "--passphrase", "AlicePass#1"])
        == EXIT_OK
    )
    assert (
        main(["keygen", "--name", "bob", "--out-dir", str(keys), "--passphrase", "BobPass#2"])
        == EXIT_OK
    )

    sample = tmp_path / "report.txt"
    envelope = tmp_path / "report.seal.json"
    recovered = tmp_path / "recovered.txt"
    sample.write_text("CLI end-to-end verification payload.", encoding="utf-8")

    rc_enc = main(
        [
            "encrypt",
            str(sample),
            "--sender-key",
            str(keys / "alice.priv.pem"),
            "--recipient-pub",
            str(keys / "bob.pub.pem"),
            "-o",
            str(envelope),
            "--passphrase",
            "AlicePass#1",
        ]
    )
    assert rc_enc == EXIT_OK
    assert envelope.exists()

    rc_ins = main(["inspect", str(envelope)])
    assert rc_ins == EXIT_OK
    out = capsys.readouterr().out
    assert "AES-256-GCM" in out
    assert "report.txt" in out

    rc_dec = main(
        [
            "decrypt",
            str(envelope),
            "--recipient-key",
            str(keys / "bob.priv.pem"),
            "--sender-pub",
            str(keys / "alice.pub.pem"),
            "-o",
            str(recovered),
            "--passphrase",
            "BobPass#2",
        ]
    )
    assert rc_dec == EXIT_OK
    assert recovered.read_text(encoding="utf-8") == "CLI end-to-end verification payload."


def test_c02_cli_rejects_tampered_envelope(tmp_path: Path):
    """C02: Tampered envelope returns EXIT_SECURITY (2) and creates no output file."""
    keys = tmp_path / "keys"
    main(["keygen", "--name", "alice", "--out-dir", str(keys), "--passphrase", "PassA1"])
    main(["keygen", "--name", "bob", "--out-dir", str(keys), "--passphrase", "PassB2"])

    sample = tmp_path / "data.txt"
    envelope = tmp_path / "data.seal.json"
    out_file = tmp_path / "bad_out.txt"
    sample.write_text("Original content", encoding="utf-8")

    main(
        [
            "encrypt",
            str(sample),
            "--sender-key",
            str(keys / "alice.priv.pem"),
            "--recipient-pub",
            str(keys / "bob.pub.pem"),
            "-o",
            str(envelope),
            "--passphrase",
            "PassA1",
        ]
    )

    doc = json.loads(envelope.read_text(encoding="utf-8"))
    doc["header"]["filename"] = "evil.txt"
    envelope.write_text(json.dumps(doc), encoding="utf-8")

    rc = main(
        [
            "decrypt",
            str(envelope),
            "--recipient-key",
            str(keys / "bob.priv.pem"),
            "--sender-pub",
            str(keys / "alice.pub.pem"),
            "-o",
            str(out_file),
            "--passphrase",
            "PassB2",
        ]
    )
    assert rc == EXIT_SECURITY
    assert not out_file.exists()


def test_c03_cli_rejects_wrong_passphrase(tmp_path: Path):
    """C03: Wrong key passphrase returns EXIT_SECURITY (2)."""
    keys = tmp_path / "keys"
    main(["keygen", "--name", "alice", "--out-dir", str(keys), "--passphrase", "TruePass"])
    main(["keygen", "--name", "bob", "--out-dir", str(keys), "--passphrase", "BobPass"])

    sample = tmp_path / "note.txt"
    sample.write_text("Hello", encoding="utf-8")

    rc = main(
        [
            "encrypt",
            str(sample),
            "--sender-key",
            str(keys / "alice.priv.pem"),
            "--recipient-pub",
            str(keys / "bob.pub.pem"),
            "-o",
            str(tmp_path / "note.seal.json"),
            "--passphrase",
            "WrongPass",
        ]
    )
    assert rc == EXIT_SECURITY
