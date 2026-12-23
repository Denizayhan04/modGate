"""Figure 5.4: false-positive rate against miss rate (lower left is better)."""
from __future__ import annotations

import matplotlib.pyplot as plt
from common import ACCENT, DETECTOR, GRAYS, INK, WIDTH_IN, comma_axis, confusion, load_results, save, style, tr

SOURCE = "results/pickleball-v2/results.json"
# Other tools: PickleBall paper (Kellas et al., CCS 2025; arXiv 2508.15987), Table 2, 252 benign and 84 malicious
# models. FPR / FNR in percent as printed there. Not measured here.
PAPER_TABLE_2 = {"ModelScan": (6.3, 10.7), "ModelTracer": (0.0, 47.6),
                 "weights-only\nunpickler": (37.7, 0.0), "PickleBall": (20.2, 0.0)}
OFFSETS = {"ModelScan": (8, 8), "ModelTracer": (8, -4), "weights-only\nunpickler": (0, 9), "PickleBall": (0, 9)}


def main() -> list:
    style()
    files = load_results(SOURCE)["files"]
    tp, tn, fp, fn = confusion(files, DETECTOR)
    ours = (100 * fp / (fp + tn), 100 * fn / (fn + tp))
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 3.6), layout="constrained")
    for name, (x, y) in PAPER_TABLE_2.items():
        ax.scatter(x, y, s=46, color=GRAYS[1], zorder=3)
        dx, dy = OFFSETS[name]
        ax.annotate(f"{name}\n({tr(x)}; {tr(y)})", (x, y), textcoords="offset points", xytext=(dx, dy),
                    ha="left" if dx > 0 else "center", fontsize=8, color=INK)
    ax.scatter(*ours, s=90, color=ACCENT, zorder=4)
    ax.annotate(f"ModGate\n({tr(ours[0])}; {tr(ours[1])})", ours, textcoords="offset points", xytext=(10, -3),
                fontsize=9, fontweight="bold", color=ACCENT)
    ax.set_xlim(-2, 43)
    ax.set_ylim(-3, 53)
    ax.set_xlabel("yanlış alarm oranı (%)")
    ax.set_ylabel("kaçırma oranı (%)")
    comma_axis(ax.xaxis)
    comma_axis(ax.yaxis)
    ax.grid(color="#EEEEEE", linewidth=0.7, zorder=0)
    ax.annotate("daha iyi", xy=(0.26, 0.12), xytext=(0.38, 0.27), xycoords="axes fraction", textcoords="axes fraction",
                fontsize=9, color=INK, ha="left", arrowprops={"arrowstyle": "-|>", "color": INK, "lw": 1.2})
    return save(fig, "fig_5_4_dagilim")


if __name__ == "__main__":
    print(*main(), sep="\n")
