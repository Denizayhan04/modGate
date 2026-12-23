"""Figure 5.1: which analyses catch the malicious files of dev-v2-run1 (static only / both / dynamic only)."""
from __future__ import annotations

import matplotlib.pyplot as plt
from common import ACCENT, ACCENT_LIGHT, GRAYS, INK, WIDTH_IN, load_results, save, style
from matplotlib_venn import venn2, venn2_circles

SOURCE = "results/dev-v2-run1/results.json"        # development set, policy 2-dev (before the freeze)


def main() -> list:
    style()
    files = [f for f in load_results(SOURCE)["files"] if f["label"] == "malicious"]
    static = {f["path"] for f in files if f["systems"]["modgate:detector-static"]["positive"]}
    dynamic = {f["path"] for f in files if f["systems"]["modgate:detector-dynamic"]["positive"]}
    only_s, only_d, both = len(static - dynamic), len(dynamic - static), len(static & dynamic)
    missed = len(files) - len(static | dynamic)

    fig, ax = plt.subplots(figsize=(WIDTH_IN, 3.1), layout="constrained")
    v = venn2(subsets=(only_s, only_d, both), set_labels=("", ""), set_colors=(GRAYS[2], ACCENT_LIGHT),
              alpha=0.85, ax=ax)
    venn2_circles(subsets=(only_s, only_d, both), linewidth=0.8, color=INK, ax=ax)
    v.get_patch_by_id("11").set_facecolor(ACCENT)
    v.get_patch_by_id("11").set_alpha(0.85)
    for region, text in (("10", f"yalnız statik\n{only_s}"), ("11", f"ikisi de\n{both}")):
        label = v.get_label_by_id(region)
        label.set_text(text)
        label.set_fontsize(9)
        label.set_color("white" if region == "11" else INK)
    small = v.get_label_by_id("01")                       # the sliver is too thin for its text: label it outside
    x, y = small.get_position()
    small.set_text("")
    ax.annotate(f"yalnız dinamik\n{only_d}", xy=(x, y), xytext=(x + 0.28, y - 0.30), fontsize=9, ha="left",
                arrowprops={"arrowstyle": "-", "color": INK, "lw": 0.8})
    ax.text(-0.62, 0.52, "Statik analiz\n(opcode)", ha="center", fontsize=9, fontweight="bold")
    ax.text(0.5, 0.52, "Dinamik analiz\n(gVisor gözlemi)", ha="center", fontsize=9, fontweight="bold")
    ax.text(0.0, -0.62, f"{len(files)} zararlı dosya; hiçbir analizin yakalamadığı: {missed}", ha="center",
            fontsize=8.5)
    ax.set_xlim(-0.95, 1.1)
    ax.set_ylim(-0.7, 0.7)
    return save(fig, "fig_5_1_venn")


if __name__ == "__main__":
    print(*main(), sep="\n")
