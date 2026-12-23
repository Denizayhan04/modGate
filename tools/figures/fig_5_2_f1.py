"""Figure 5.2: F1 of the ModGate detector rows and the four scanners on the PickleBall set (268 benign, 84 malicious).
"""
from __future__ import annotations

import matplotlib.pyplot as plt
from common import ACCENT, GRAYS, WIDTH_IN, comma_axis, confusion, f1, load_results, save, style, tr

SOURCE = "results/pickleball-v2/results.json"
ROWS = (("modgate:detector", "ModGate dedektör", True),
        ("modgate:detector+ns", "ModGate dedektör\n+ isim alanı kuralı", True),
        ("picklescan", "picklescan", False), ("modelscan", "modelscan", False),
        ("fickling", "fickling", False), ("modelaudit", "modelaudit", False))


def main() -> list:
    style()
    files = load_results(SOURCE)["files"]
    values = []
    for system, label, ours in ROWS:
        tp, _, fp, fn = confusion(files, system)
        values.append((100 * f1(tp, fp, fn), label, ours))
    values.sort(key=lambda v: v[0])                       # best bar at the top of a horizontal chart
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 3.0), layout="constrained")
    for i, (v, label, ours) in enumerate(values):
        ax.barh(i, v, height=0.62, color=ACCENT if ours else GRAYS[2], edgecolor="none")
        ax.text(v + 1.2, i, tr(v), va="center", fontsize=9, fontweight="bold" if ours else None)
    ax.set_yticks(range(len(values)), [v[1] for v in values])
    ax.set_xlim(0, 108)
    ax.set_xticks(range(0, 101, 20))
    comma_axis(ax.xaxis)
    ax.set_xlabel("F1 (%)")
    ax.tick_params(axis="y", length=0)
    return save(fig, "fig_5_2_f1")


if __name__ == "__main__":
    print(*main(), sep="\n")
