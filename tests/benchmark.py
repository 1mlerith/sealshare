"""Reproducible performance benchmark for SealShare.

Measures:
1. RSA key-pair generation latency (RSA-2048 vs RSA-3072).
2. Hybrid encrypt+sign and verify+decrypt latency, throughput, and JSON envelope
   size overhead across 1 KiB, 100 KiB, 1 MiB, 10 MiB, and 25 MiB payloads.

Outputs:
- results/benchmark_results.json
- results/benchmark_results.csv
- results/benchmark_chart.png
"""

from __future__ import annotations

import csv
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import cryptography
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import psutil

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from sealshare.crypto import decrypt_envelope, encrypt_bytes, generate_keypair  # noqa: E402

RESULTS_DIR = ROOT / "results"
SIZES: list[tuple[str, int]] = [
    ("1 KiB", 1024),
    ("100 KiB", 100 * 1024),
    ("1 MiB", 1024 * 1024),
    ("10 MiB", 10 * 1024 * 1024),
    ("25 MiB", 25 * 1024 * 1024),
]
REPS = 10
KEYGEN_REPS = 5


def get_cpu_name() -> str:
    if platform.system() == "Windows":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
        except OSError:
            pass
    return platform.processor() or platform.machine()


def collect_environment() -> dict:
    mem_gb = round(psutil.virtual_memory().total / (1024**3), 1)
    return {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "cpu": get_cpu_name(),
        "logical_cores": os.cpu_count(),
        "ram_gib": mem_gb,
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "repetitions": REPS,
        "warmup_runs": 1,
    }


def benchmark_keygen(bits: int) -> dict:
    # One warm-up generation
    generate_keypair(bits)
    samples_ms: list[float] = []
    for _ in range(KEYGEN_REPS):
        t0 = time.perf_counter()
        generate_keypair(bits)
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    return {
        "rsa_bits": bits,
        "reps": KEYGEN_REPS,
        "median_ms": round(statistics.median(samples_ms), 2),
        "mean_ms": round(statistics.mean(samples_ms), 2),
        "stdev_ms": round(statistics.stdev(samples_ms), 2),
    }


def benchmark_payloads(bits: int) -> list[dict]:
    sender_priv, sender_pub = generate_keypair(bits)
    recip_priv, recip_pub = generate_keypair(bits)

    rows: list[dict] = []
    for label, size_bytes in SIZES:
        payload = os.urandom(size_bytes)
        filename = f"bench_{size_bytes}.bin"

        # Warm-up
        warm_env = encrypt_bytes(payload, filename, sender_priv, recip_pub)
        plain, _ = decrypt_envelope(warm_env, recip_priv, sender_pub)
        assert len(plain) == size_bytes

        enc_times_ms: list[float] = []
        dec_times_ms: list[float] = []
        envelope_bytes = 0

        for _ in range(REPS):
            t0 = time.perf_counter()
            env = encrypt_bytes(payload, filename, sender_priv, recip_pub)
            t1 = time.perf_counter()
            recovered, _ = decrypt_envelope(env, recip_priv, sender_pub)
            t2 = time.perf_counter()
            assert len(recovered) == size_bytes
            enc_times_ms.append((t1 - t0) * 1000.0)
            dec_times_ms.append((t2 - t1) * 1000.0)

        envelope_bytes = len(json.dumps(warm_env, indent=2).encode("utf-8"))
        size_mib = size_bytes / (1024 * 1024)
        enc_med = statistics.median(enc_times_ms)
        dec_med = statistics.median(dec_times_ms)

        rows.append(
            {
                "rsa_bits": bits,
                "size_label": label,
                "size_bytes": size_bytes,
                "envelope_bytes": envelope_bytes,
                "overhead_ratio": round(envelope_bytes / size_bytes, 4),
                "enc_median_ms": round(enc_med, 3),
                "enc_mean_ms": round(statistics.mean(enc_times_ms), 3),
                "enc_stdev_ms": round(statistics.stdev(enc_times_ms), 3),
                "dec_median_ms": round(dec_med, 3),
                "dec_mean_ms": round(statistics.mean(dec_times_ms), 3),
                "dec_stdev_ms": round(statistics.stdev(dec_times_ms), 3),
                "enc_throughput_mibs": round(size_mib / (enc_med / 1000.0), 2),
                "dec_throughput_mibs": round(size_mib / (dec_med / 1000.0), 2),
            }
        )
    return rows


def generate_chart(rows_2048: list[dict], rows_3072: list[dict], out_path: Path) -> None:
    labels = [r["size_label"] for r in rows_2048]
    x = list(range(len(labels)))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8.2, 3.35), dpi=300)
    plt.rcParams.update({"font.size": 8.5, "font.family": "serif"})

    # Panel A: Median Latency (log scale)
    ax1.plot(
        x, [r["enc_median_ms"] for r in rows_2048],
        marker="o", linewidth=1.8, color="#1f4e79", label="Encrypt+Sign (RSA-2048)"
    )
    ax1.plot(
        x, [r["dec_median_ms"] for r in rows_2048],
        marker="s", linewidth=1.8, linestyle="--", color="#2e8b57", label="Verify+Decrypt (RSA-2048)"
    )
    ax1.plot(
        x, [r["enc_median_ms"] for r in rows_3072],
        marker="^", linewidth=1.5, color="#c0504d", label="Encrypt+Sign (RSA-3072)"
    )
    ax1.plot(
        x, [r["dec_median_ms"] for r in rows_3072],
        marker="d", linewidth=1.5, linestyle="--", color="#d9822b", label="Verify+Decrypt (RSA-3072)"
    )
    ax1.set_yscale("log")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_xlabel("Plaintext File Size", fontsize=9)
    ax1.set_ylabel("Median Processing Time (ms, log)", fontsize=9)
    ax1.set_title("(a) End-to-End Processing Latency", fontsize=9.5, fontweight="bold")
    ax1.grid(True, which="both", linestyle=":", alpha=0.5)
    ax1.legend(fontsize=7.2, loc="upper left", frameon=True)

    # Panel B: Effective Throughput
    ax2.plot(
        x, [r["enc_throughput_mibs"] for r in rows_2048],
        marker="o", linewidth=1.8, color="#1f4e79", label="Encrypt+Sign (RSA-2048)"
    )
    ax2.plot(
        x, [r["dec_throughput_mibs"] for r in rows_2048],
        marker="s", linewidth=1.8, linestyle="--", color="#2e8b57", label="Verify+Decrypt (RSA-2048)"
    )
    ax2.plot(
        x, [r["enc_throughput_mibs"] for r in rows_3072],
        marker="^", linewidth=1.5, color="#c0504d", label="Encrypt+Sign (RSA-3072)"
    )
    ax2.plot(
        x, [r["dec_throughput_mibs"] for r in rows_3072],
        marker="d", linewidth=1.5, linestyle="--", color="#d9822b", label="Verify+Decrypt (RSA-3072)"
    )
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels)
    ax2.set_xlabel("Plaintext File Size", fontsize=9)
    ax2.set_ylabel("Effective Throughput (MiB/s)", fontsize=9)
    ax2.set_title("(b) End-to-End Throughput Scaling", fontsize=9.5, fontweight="bold")
    ax2.grid(True, linestyle=":", alpha=0.5)
    ax2.legend(fontsize=7.2, loc="lower right", frameon=True)

    fig.tight_layout(pad=1.2)
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    env = collect_environment()
    print("Benchmark environment:", json.dumps(env, indent=2))

    keygen_results = [benchmark_keygen(2048), benchmark_keygen(3072)]
    print("Key generation:", json.dumps(keygen_results, indent=2))

    rows_2048 = benchmark_payloads(2048)
    rows_3072 = benchmark_payloads(3072)
    all_rows = rows_2048 + rows_3072

    json_path = RESULTS_DIR / "benchmark_results.json"
    json_path.write_text(
        json.dumps(
            {
                "environment": env,
                "keygen": keygen_results,
                "end_to_end": all_rows,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    csv_path = RESULTS_DIR / "benchmark_results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(all_rows[0].keys()))
        writer.writeheader()
        writer.writerows(all_rows)

    chart_path = RESULTS_DIR / "benchmark_chart.png"
    generate_chart(rows_2048, rows_3072, chart_path)

    print(f"\nSaved benchmark data to:\n  {json_path}\n  {csv_path}\n  {chart_path}")
    print("\nSummary (RSA-2048 median):")
    for r in rows_2048:
        print(
            f"  {r['size_label']:>7} | enc={r['enc_median_ms']:7.2f} ms ({r['enc_throughput_mibs']:6.1f} MiB/s) "
            f"| dec={r['dec_median_ms']:7.2f} ms ({r['dec_throughput_mibs']:6.1f} MiB/s) "
            f"| env={r['envelope_bytes']:,} B ({r['overhead_ratio']:.2f}x)"
        )
    print("\nSummary (RSA-3072 median):")
    for r in rows_3072:
        print(
            f"  {r['size_label']:>7} | enc={r['enc_median_ms']:7.2f} ms ({r['enc_throughput_mibs']:6.1f} MiB/s) "
            f"| dec={r['dec_median_ms']:7.2f} ms ({r['dec_throughput_mibs']:6.1f} MiB/s) "
            f"| env={r['envelope_bytes']:,} B ({r['overhead_ratio']:.2f}x)"
        )


if __name__ == "__main__":
    main()
