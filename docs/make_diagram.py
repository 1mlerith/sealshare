"""Generate a publication-grade architecture and data-flow diagram for SealShare.

Outputs:
- docs/architecture.png (300 DPI, sized for IEEE two-column full-width figure)
"""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as patches
import matplotlib.pyplot as plt

OUT = Path(__file__).resolve().parent / "architecture.png"


def draw_box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    subtitle: str = "",
    fc: str = "#f4f7fb",
    ec: str = "#1f4e79",
    title_color: str = "#0f2942",
    lw: float = 1.2,
    fontsize: float = 7.8,
) -> None:
    box = patches.FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.04,rounding_size=0.08",
        facecolor=fc,
        edgecolor=ec,
        linewidth=lw,
    )
    ax.add_patch(box)
    if subtitle:
        ax.text(
            x + w / 2,
            y + h * 0.64,
            title,
            ha="center",
            va="center",
            fontsize=fontsize,
            fontweight="bold",
            color=title_color,
        )
        ax.text(
            x + w / 2,
            y + h * 0.28,
            subtitle,
            ha="center",
            va="center",
            fontsize=fontsize - 1.1,
            color="#334155",
        )
    else:
        ax.text(
            x + w / 2,
            y + h / 2,
            title,
            ha="center",
            va="center",
            fontsize=fontsize,
            fontweight="bold",
            color=title_color,
        )


def arrow(ax, x1: float, y1: float, x2: float, y2: float, color: str = "#334155", ls: str = "-") -> None:
    ax.annotate(
        "",
        xy=(x2, y2),
        xytext=(x1, y1),
        arrowprops=dict(
            arrowstyle="-|>,head_length=0.45,head_width=0.25",
            color=color,
            lw=1.1,
            linestyle=ls,
            shrinkA=1,
            shrinkB=1,
        ),
    )


def main() -> None:
    plt.rcParams.update({"font.family": "sans-serif"})
    fig, ax = plt.subplots(figsize=(10.2, 4.35), dpi=300)
    ax.set_xlim(0, 10.2)
    ax.set_ylim(0, 4.35)
    ax.axis("off")

    # Zone backdrops
    sender_bg = patches.FancyBboxPatch(
        (0.12, 0.14), 3.45, 4.06,
        boxstyle="round,pad=0.04,rounding_size=0.12",
        facecolor="#f7fafc", edgecolor="#94a3b8", linewidth=1.0, linestyle="--"
    )
    channel_bg = patches.FancyBboxPatch(
        (3.82, 0.55), 2.52, 3.30,
        boxstyle="round,pad=0.04,rounding_size=0.12",
        facecolor="#fffbeb", edgecolor="#d97706", linewidth=1.1, linestyle="-"
    )
    recip_bg = patches.FancyBboxPatch(
        (6.58, 0.14), 3.50, 4.06,
        boxstyle="round,pad=0.04,rounding_size=0.12",
        facecolor="#f5fbf8", edgecolor="#64748b", linewidth=1.0, linestyle="--"
    )
    ax.add_patch(sender_bg)
    ax.add_patch(channel_bg)
    ax.add_patch(recip_bg)

    # Zone headers
    ax.text(1.84, 4.00, "SENDER  (Encrypt & Sign)", ha="center", va="center", fontsize=9.0, fontweight="bold", color="#1e3a5f")
    ax.text(5.08, 3.63, "UNTRUSTED CHANNEL", ha="center", va="center", fontsize=8.4, fontweight="bold", color="#92400e")
    ax.text(5.08, 3.37, "JSON Envelope (.seal.json)", ha="center", va="center", fontsize=7.5, style="italic", color="#78350f")
    ax.text(8.33, 4.00, "RECIPIENT  (Verify-then-Decrypt)", ha="center", va="center", fontsize=9.0, fontweight="bold", color="#14532d")

    # --- Sender boxes (exact execution order) ---
    draw_box(ax, 0.34, 3.22, 1.44, 0.54, "1. Plaintext + Hash", "Compute SHA-256(M) || M", fc="#e0f2fe", ec="#0369a1", fontsize=7.3)
    draw_box(ax, 1.98, 3.22, 1.46, 0.54, "2. OS CSPRNG", "Fresh 256b DEK + 96b Nonce", fc="#ede9fe", ec="#6d28d9", fontsize=7.3)

    draw_box(ax, 0.34, 2.28, 1.44, 0.60, "3. Header & AAD", "filename, size, UTC, FPs\n+ wrapped_key", fc="#f1f5f9", ec="#475569", fontsize=7.0)
    draw_box(ax, 1.98, 2.28, 1.46, 0.60, "2b. RSA-OAEP-SHA256", "Wrap DEK with\nRecipient Public Key", fc="#dbeafe", ec="#1d4ed8", fontsize=7.0)

    draw_box(ax, 0.34, 1.32, 3.10, 0.60, "4. AES-256-GCM Authenticated Encryption", "Encrypt(DEK, Nonce, SHA-256(M)||M, AAD)  ->  Ciphertext || 128b Tag", fc="#dbeafe", ec="#1d4ed8", fontsize=7.1)
    draw_box(ax, 0.34, 0.34, 3.10, 0.62, "5. RSA-PSS-SHA256 Signature (salt = 32 B)", "Sign('SEALSHARE-ENV-V1' || canonical envelope) w/ Sender PrivKey", fc="#e0e7ff", ec="#3730a3", fontsize=7.1)

    # Sender arrows (clean routing, zero crossing over boxes)
    arrow(ax, 2.71, 3.22, 2.71, 2.92)       # CSPRNG -> RSA-OAEP
    arrow(ax, 1.98, 2.58, 1.82, 2.58)       # RSA-OAEP (wrapped_key) -> Header & AAD
    arrow(ax, 1.06, 2.28, 1.06, 1.96)       # Header & AAD -> AES-GCM
    # Plaintext+Hash routed cleanly along left gutter -> AES-GCM
    ax.plot([0.30, 0.21, 0.21], [3.49, 3.49, 1.62], color="#0369a1", lw=1.1, ls="--")
    arrow(ax, 0.21, 1.62, 0.31, 1.62, color="#0369a1", ls="--")
    # CSPRNG routed cleanly through middle gap (x=1.88) -> AES-GCM
    ax.plot([2.22, 2.22, 1.88], [3.18, 3.04, 3.04], color="#6d28d9", lw=1.1, ls="--")
    arrow(ax, 1.88, 3.04, 1.88, 1.96, color="#6d28d9", ls="--")
    arrow(ax, 1.89, 1.32, 1.89, 1.00)       # AES-GCM -> RSA-PSS

    # --- Center Envelope ---
    env_fields = [
        ("version + algorithms", "Policy lock: v1.0, AES-256-GCM, RSA-OAEP/PSS"),
        ("header", "filename, plaintext_size, UTC time, sender/recip FP"),
        ("wrapped_key", "Base64 RSA-OAEP(DEK)  [256 B / 384 B]"),
        ("nonce", "Base64 96-bit CSPRNG nonce  [12 B]"),
        ("ciphertext", "Base64 AES-GCM(SHA-256(M)||M) || Tag"),
        ("signature", "Base64 RSA-PSS(domain || canonical JSON)"),
    ]
    y_top = 2.86
    for i, (fname, fdesc) in enumerate(env_fields):
        yy = y_top - i * 0.43
        box = patches.FancyBboxPatch(
            (3.96, yy), 2.24, 0.30,
            boxstyle="round,pad=0.025,rounding_size=0.06",
            facecolor="#ffffff", edgecolor="#b45309", linewidth=0.9,
        )
        ax.add_patch(box)
        ax.text(5.08, yy + 0.20, fname, ha="center", va="center", fontsize=6.9, fontweight="bold", color="#78350f")
        ax.text(5.08, yy + 0.08, fdesc, ha="center", va="center", fontsize=5.8, color="#334155")

    # Sender -> Channel -> Recipient arrows
    arrow(ax, 3.46, 0.65, 3.92, 0.86, color="#b45309")
    arrow(ax, 6.24, 2.22, 6.72, 3.44, color="#15803d")

    # --- Recipient boxes (top-down verification chain) ---
    draw_box(ax, 6.76, 3.20, 3.16, 0.56, "1. Policy & Fingerprint Check", "Enforce v1.0, algorithms, >=2048b keys, sender/recip FP", fc="#dcfce7", ec="#15803d", fontsize=7.2)
    draw_box(ax, 6.76, 2.46, 3.16, 0.54, "2. RSA-PSS Verify (Verify-then-Decrypt)", "Verify full envelope signature w/ trusted Sender PubKey", fc="#e0e7ff", ec="#3730a3", fontsize=7.2)
    draw_box(ax, 6.76, 1.72, 3.16, 0.54, "3. RSA-OAEP Unwrap DEK", "Unlock Recipient PrivKey (PKCS#8 PBES2) -> recover DEK", fc="#dbeafe", ec="#1d4ed8", fontsize=7.2)
    draw_box(ax, 6.76, 0.98, 3.16, 0.54, "4. AES-256-GCM Decrypt & AAD Verify", "Recompute AAD; authenticate tag; recover SHA-256(M)||M", fc="#dbeafe", ec="#1d4ed8", fontsize=7.2)
    draw_box(ax, 6.76, 0.26, 3.16, 0.52, "5. Inner SHA-256 Check & Commit", "Confirm digest & size; fail-closed (no file on any error)", fc="#dcfce7", ec="#166534", fontsize=7.2)

    arrow(ax, 8.34, 3.20, 8.34, 3.00)
    arrow(ax, 8.34, 2.46, 8.34, 2.26)
    arrow(ax, 8.34, 1.72, 8.34, 1.52)
    arrow(ax, 8.34, 0.98, 8.34, 0.78)

    # Bottom note on threat rejection
    ax.text(
        5.08,
        0.24,
        "Any check failure aborts immediately\n(Exit code 2; zero plaintext written)",
        ha="center",
        va="center",
        fontsize=6.9,
        fontweight="bold",
        color="#991b1b",
        bbox=dict(boxstyle="round,pad=0.25", facecolor="#fef2f2", edgecolor="#dc2626", lw=0.9),
    )

    fig.tight_layout(pad=0.25)
    fig.savefig(OUT, dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"Saved diagram to {OUT}")


if __name__ == "__main__":
    main()
