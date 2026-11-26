"""Draw docs/architecture.png (components, data flow, key locations, trust boundaries).

    python docs/architecture.py
"""
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

INK = "#1f2933"
MUTED = "#3e4c59"
GREEN = ("#e6f4ea", "#2f855a")
BLUE = ("#edf3fb", "#2b6cb0")
AMBER = ("#fdf5e8", "#b7791f")
RED = ("#fdecec", "#c53030")
WHITE = ("#ffffff", "#616e7c")
KEY = ("#fff8db", "#b7791f")

fig, ax = plt.subplots(figsize=(12, 10), dpi=160)
ax.set_xlim(0, 130)
ax.set_ylim(0, 108)
ax.axis("off")


def zone(y0, y1, style, title, dashed=False):
    fill, edge = style
    ax.add_patch(FancyBboxPatch((2, y0), 126, y1 - y0, boxstyle="round,pad=0.3,rounding_size=1.5",
                                fc=fill, ec=edge, lw=1.6, ls=(0, (5, 3)) if dashed else "-"))
    ax.text(3.5, y1 - 1.2, title, fontsize=10, fontweight="bold", color=edge, va="top")


def box(cx, cy, w, h, title, body, style=WHITE):
    fill, edge = style
    ax.add_patch(FancyBboxPatch((cx - w / 2, cy - h / 2), w, h,
                                boxstyle="round,pad=0.25,rounding_size=1", fc=fill, ec=edge, lw=1.3))
    ax.text(cx, cy + h / 2 - 1.3, title, fontsize=9.5, fontweight="bold", color=INK,
            ha="center", va="top")
    ax.text(cx, cy + h / 2 - 4.3, body, fontsize=7.6, color=MUTED, ha="center", va="top",
            linespacing=1.4)


def arrow(p, q, label="", color=INK, both=False, ls="-", lpos=0.5, dx=0.0, dy=0.0, ha="center"):
    ax.add_patch(FancyArrowPatch(p, q, arrowstyle="<|-|>" if both else "-|>", mutation_scale=11,
                                 color=color, lw=1.25, ls=ls, shrinkA=0, shrinkB=0))
    if label:
        x = p[0] + (q[0] - p[0]) * lpos + dx
        y = p[1] + (q[1] - p[1]) * lpos + dy
        ax.text(x, y, label, fontsize=7.6, color=color, ha=ha, va="center",
                bbox=dict(fc="white", ec="none", pad=0.5, alpha=0.95))


# ---- zones (top to bottom) ----
zone(91, 106, GREEN, "TRUSTED: the user at the terminal")
zone(45, 88, BLUE, "TRUSTED WHILE RUNNING: the sfm process (password, KEK, Master Key and DEKs exist only here)")
zone(14, 37, AMBER, "UNTRUSTED: the file system (contents may be read, copied, replaced or modified)", dashed=True)
zone(1, 11, RED, "THREAT ACTORS")

# ---- user ----
box(22, 97, 36, 8, "User", "sub-command and file paths as arguments\nmaster password typed into getpass (no echo)")

# ---- process: row 1 ----
box(22, 73, 36, 18, "cli.py", "parses arguments (argparse)\nvalidates paths and passwords\nasks before secure deletion\nprints generic errors only\nexit codes 0 / 1 / 2 / 130\ndisables core dumps")
box(65, 75, 34, 14, "keystore.py", "Argon2id(password, salt) -> KEK\nKEK unwraps the Master Key\n(AES-256-GCM, KDF params as AAD)\nmin and max KDF cost enforced", KEY)
box(108, 75, 34, 14, "crypto.py", "only module that calls the\ncryptography / argon2 libraries\nSecureBuffer: bytearray, mlock(2),\nzeroed and unlocked on exit", RED)

# ---- process: row 2 ----
box(22, 53.5, 36, 13, "audit.py", "one JSON record per event:\nts, event, outcome, session,\nuser, uid, src (+ file, bytes)\nno passwords, keys or plaintext")
box(65, 54, 34, 15, "fileformat.py", "fresh random DEK per file,\nwrapped by the Master Key\nAES-256-GCM, 64 KiB chunks;\nheader + counter + last flag as AAD", KEY)
box(108, 54, 34, 15, "fileio.py", "open with O_NOFOLLOW, fstat checks:\nregular file, owned by the user\nwrite: temp 0600, fsync, atomic rename\nsecure_delete: overwrite, fsync,\ntruncate, rename, unlink")

# ---- file system ----
box(18, 24, 28, 14, "audit.log  (0600)", "JSON lines,\nopened O_APPEND|O_NOFOLLOW")
box(50, 24, 28, 14, "keystore.json  (0600)", "salt, t / m / p,\nnonce, wrapped Master Key")
box(82, 24, 28, 14, "*.sfm files  (0600)", "header: file id, nonces,\nwrapped DEK; GCM chunks")
box(113, 24, 26, 14, "plaintext files", "files to encrypt and\ndecrypted output")

# ---- attackers ----
ax.text(65, 5.2, "other local users (no root)   |   whoever obtains a copy of the disk or a backup   |   "
        "malware that can write files but cannot read process memory",
        fontsize=8.2, color=RED[1], ha="center", va="center")

# ---- flows ----
arrow((22, 92.9), (22, 82.2), "commands, password", color=RED[1], lpos=0.45, dx=1.5, ha="left")
arrow((40.2, 75), (47.8, 75))
arrow((82.2, 75), (90.8, 75), "KDF / AEAD", lpos=0.5, dy=1.8)
arrow((22, 63.8), (22, 60.2), "events", lpos=0.5, dx=1.5, ha="left")
arrow((65, 67.8), (65, 61.7), "Master Key", lpos=0.5, dx=1.5, ha="left", ls="--")
arrow((40.2, 66), (47.8, 60), "file ops")
arrow((82.2, 54), (90.8, 54), "streams", lpos=0.5, dy=1.8)
arrow((22, 46.8), (18, 31.2), "append", lpos=0.38, dx=1.5, ha="left")
arrow((99, 46.3), (56, 31.2), "keystore read/write", both=True, lpos=0.62, dy=1.0)
arrow((105, 46.3), (86, 31.2), "ciphertext", both=True, lpos=0.3, dx=1.5, ha="left")
arrow((113, 46.3), (113, 31.2), "plaintext", both=True, lpos=0.4, dx=1.5, ha="left")
arrow((65, 11.3), (65, 16.8), "", color=RED[1], ls=":")
arrow((100, 11.3), (100, 16.8), "", color=RED[1], ls=":")
arrow((30, 11.3), (30, 16.8), "", color=RED[1], ls=":")

out = Path(__file__).with_name("architecture.png")
fig.savefig(out, bbox_inches="tight", facecolor="white")
print(f"wrote {out}")
