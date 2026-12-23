"""Figure 4.4: what each signal does in the gate profile and in the detector profile, side by side.

Facts used: decide/engine.py (_file_verdict, evaluate_detector) and decide/policy.json (version 2): ERROR rejects,
CRITICAL of opcode (dangerous_import) and of sandbox rejects and blocks the hash, CRITICAL of the four external
tools only counts as SUSPICIOUS (needs the dynamic stage; dynamic findings reject), missing coverage rejects; in the
detector profile only opcode dangerous_import (no code-object constructor) and CRITICAL sandbox behaviour in the
observe run are alarms, everything else lands in a report column.
"""
from __future__ import annotations

from gv import GRAYS, accent, external, new, plain, render

ROWS = (  # signal, gate outcome, detector outcome (None = no alarm, column named)
    ("opcode: dangerous_import\n(CRITICAL)", "REJECT\nhash engellenir", "ALARM"),
    ("sandbox: davranış\n(CRITICAL)", "REJECT\nhash engellenir", "ALARM"),
    ("dış araç: CRITICAL\n(picklescan, modelscan,\nfickling, modelaudit)",
     "SUSPICIOUS: dinamik analize gider\ntemizse CONVERT_ONLY", "external_critical"),
    ("ERROR\n(herhangi bir kaynak)", "REJECT\n(hata → kapalı)", "error  (resource_limit dahil)"),
    ("kapsam eksiği\n(opcode taramadı, analizci\nçalışmadı, gözlem bitmedi)", "REJECT", "coverage_missing"),
    ("load_failed\n(sandbox yükleyemedi)", "REJECT\n(dinamik bulgu)", "load_failed"),
    ("kod nesnesi\n(cloudpickle / dill kurucusu)", "REJECT\n(opcode CRITICAL)", "code_object"),
)


def main() -> list:
    g = new("TB", nodesep="0.45", ranksep="0.22")
    g.node("hg", "Kapı profili  (gate)", shape="plaintext", style="", fontsize="11", fontcolor="#222222")
    g.node("hs", "sinyal", shape="plaintext", style="", fontsize="11", fontcolor="#222222")
    g.node("hd", "Dedektör profili  (detector)", shape="plaintext", style="", fontsize="11", fontcolor="#222222")
    with g.subgraph() as top:
        top.attr(rank="same")
        top.edge("hg", "hs", style="invis")
        top.edge("hs", "hd", style="invis")
    prev = "hs"
    for i, (signal, gate, det) in enumerate(ROWS):
        s, a, b = f"s{i}", f"g{i}", f"d{i}"
        external(g, s, signal, width="2.1")
        if gate.startswith("REJECT"):
            plain(g, a, gate, color=GRAYS[0], penwidth="1.6", width="2.2")
        else:
            plain(g, a, gate, color=GRAYS[1], style="rounded,dashed,filled", width="2.2")
        if det == "ALARM":
            accent(g, b, "ALARM", width="2.2")
        else:
            plain(g, b, f"alarm yok\nsütun: {det}", color=GRAYS[1], fontcolor=GRAYS[0], width="2.2")
        with g.subgraph() as row:
            row.attr(rank="same")
            row.edge(a, s, dir="back")                         # same-rank edges put the tail on the left
            row.edge(s, b)
        g.edge(prev, s, style="invis")
        prev = s
    g.edge("hs", "s0", style="invis")
    return render(g, "fig_4_4_karar_akisi")


if __name__ == "__main__":
    print(*main(), sep="\n")
