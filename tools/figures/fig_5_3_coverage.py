"""Figure 5.3: how thoroughly the 268 benign PickleBall files were examined (opcode completion, observe status)."""
from __future__ import annotations

import matplotlib.pyplot as plt
from common import ACCENT, ACCENT_LIGHT, GRAYS, INK, WIDTH_IN, load_results, save, style

SOURCE = "results/pickleball-v2/results.json"


def observe_status(f: dict) -> str:
    """One exclusive status per file; the columns can overlap, so the first match in this order wins."""
    cols = f["detector_columns"]
    for key, name in (("resource_limit", "resource_limit"), ("error", "error"), ("load_failed", "load_failed")):
        if cols.get(key):
            return name
    return "hatasız"


def main() -> list:
    style()
    benign = [f for f in load_results(SOURCE)["files"] if f["label"] == "benign"]
    n = len(benign)
    opcode_ok = sum(1 for f in benign if f["systems"]["modgate:detector-static"]["covered"])
    status = {k: 0 for k in ("hatasız", "load_failed", "error", "resource_limit")}
    for f in benign:
        status[observe_status(f)] += 1

    bars = (("opcode\nanalizi", (("tamamlandı", opcode_ok, ACCENT, "white"),
                                 ("tamamlanmadı", n - opcode_ok, GRAYS[0], "white"))),
            ("gözlem\ndurumu", (("hatasız", status["hatasız"], ACCENT, "white"),
                                ("load_failed", status["load_failed"], ACCENT_LIGHT, INK),
                                ("error", status["error"], GRAYS[2], INK),
                                ("resource_limit", status["resource_limit"], GRAYS[0], "white"))))
    fig, ax = plt.subplots(figsize=(WIDTH_IN, 2.5), layout="constrained")
    for row, (title, segments) in enumerate(reversed(bars)):
        left = 0
        for name, count, color, text_color in segments:
            ax.barh(row, count, left=left, height=0.55, color=color, edgecolor="white", linewidth=1.2)
            if count > 40:
                ax.text(left + count / 2, row, f"{name}\n{count}", ha="center", va="center", fontsize=8,
                        color=text_color)
            elif count:                                        # narrow segment: name and count above the bar
                ax.annotate(f"{name}: {count}", (left + count / 2, row + 0.275), xytext=(0, 5),
                            textcoords="offset points", ha="right" if left + count >= n else "center",
                            fontsize=8, color=INK)
            left += count
        assert left == n, (title, left, n)
    ax.set_yticks(range(len(bars)), [b[0] for b in reversed(bars)])
    ax.set_xlim(0, n)
    ax.set_xlabel(f"benign dosya sayısı (toplam {n})")
    ax.tick_params(axis="y", length=0)
    return save(fig, "fig_5_3_kapsam")


if __name__ == "__main__":
    print(*main(), sep="\n")
