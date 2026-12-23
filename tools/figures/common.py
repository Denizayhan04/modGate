"""Shared style and helpers for the thesis figures (run with tools/venvs/figures/bin/python).

Figures read result files only; nothing here touches rules, the frozen code set or model files. Labels are Turkish
with a decimal comma, no title inside the picture (the thesis carries it as a caption), white background, ModGate is
the only accent colour, width about 16 cm.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(os.environ.get("MODGATE_FIGURES_OUT") or ROOT / "docs" / "figures")
WIDTH_IN = 16 / 2.54                      # 16 cm, fits an A4 text block

ACCENT = "#0B6E99"                        # ModGate, the only colour
ACCENT_LIGHT = "#9CCBE0"
INK = "#222222"
GRAYS = ("#4D4D4D", "#8A8A8A", "#B9B9B9", "#DCDCDC")

DETECTOR, DETECTOR_NS = "modgate:detector", "modgate:detector+ns"
DETECTOR_STATIC, DETECTOR_DYNAMIC = "modgate:detector-static", "modgate:detector-dynamic"


def style() -> None:
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 8.5, "axes.edgecolor": INK, "axes.labelcolor": INK,
        "text.color": INK, "xtick.color": INK, "ytick.color": INK, "axes.spines.top": False,
        "axes.spines.right": False, "figure.facecolor": "white", "axes.facecolor": "white",
        "savefig.facecolor": "white", "svg.fonttype": "path", "axes.linewidth": 0.8,
    })


def tr(x: float, digits: int = 1) -> str:
    """Number with a decimal comma."""
    return f"{x:.{digits}f}".replace(".", ",")


def comma_axis(axis, digits: int = 0) -> None:
    axis.set_major_formatter(FuncFormatter(lambda v, _: tr(v, digits)))


def save(fig, name: str) -> list[Path]:
    OUT.mkdir(parents=True, exist_ok=True)
    paths = []
    for ext in ("png", "svg"):
        p = OUT / f"{name}.{ext}"
        fig.savefig(p, dpi=300 if ext == "png" else None)
        paths.append(p)
    plt.close(fig)
    return paths


def load_results(rel: str) -> dict:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def confusion(files: list[dict], system: str) -> tuple[int, int, int, int]:
    """TP, TN, FP, FN from a bench ``results.json`` file list (positive = malicious)."""
    tp = tn = fp = fn = 0
    for f in files:
        pos, pred = f["label"] == "malicious", bool(f["systems"][system]["positive"])
        tp += pos and pred
        fn += pos and not pred
        fp += (not pos) and pred
        tn += (not pos) and not pred
    return tp, tn, fp, fn


def f1(tp: int, fp: int, fn: int) -> float:
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0
