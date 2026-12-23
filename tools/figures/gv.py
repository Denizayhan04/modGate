"""Graphviz helpers for the architecture figures (needs the ``dot`` program: apt install graphviz)."""
from __future__ import annotations

import shutil
from pathlib import Path

import graphviz
from common import ACCENT, ACCENT_LIGHT, GRAYS, INK, OUT, WIDTH_IN

FONT = "DejaVu Sans"


def new(rankdir: str = "TB", size_in: float = WIDTH_IN, **extra) -> graphviz.Digraph:
    g = graphviz.Digraph()
    attrs = {"rankdir": rankdir, "bgcolor": "white", "fontname": FONT, "fontsize": "10", "nodesep": "0.35",
             "ranksep": "0.45", "size": f"{size_in - 0.05:.2f},12", "dpi": "300", "pad": "0.1", **extra}
    g.attr(**attrs)
    g.attr("node", shape="box", style="rounded,filled", fillcolor="white", color=GRAYS[0], fontname=FONT,
           fontsize="9", fontcolor=INK, margin="0.12,0.07", penwidth="1.0")
    g.attr("edge", fontname=FONT, fontsize="8", color=GRAYS[0], fontcolor=INK, arrowsize="0.7")
    return g


def accent(g, name: str, label: str, **kw) -> None:
    """A ModGate component: the one accent colour."""
    g.node(name, label, fillcolor=ACCENT, color=ACCENT, fontcolor="white", **kw)


def plain(g, name: str, label: str, **kw) -> None:
    g.node(name, label, **kw)


def external(g, name: str, label: str, **kw) -> None:
    """Something that is not ModGate code (external tool, outside actor)."""
    g.node(name, label, fillcolor=GRAYS[3], color=GRAYS[1], **kw)


def planned(g, name: str, label: str, **kw) -> None:
    g.node(name, label, style="rounded,dashed", color=GRAYS[1], fontcolor=GRAYS[0], **kw)


def cluster(g, name: str, label: str, **kw):
    sub = graphviz.Digraph(name=f"cluster_{name}")
    sub.attr(label=label, style="rounded", color=GRAYS[2], fontname=FONT, fontsize="9", fontcolor=GRAYS[0],
             labeljust="l", margin="10", **kw)
    return sub


def render(g: graphviz.Digraph, name: str) -> list[Path]:
    if shutil.which("dot") is None:
        raise SystemExit("the Graphviz program `dot` is not installed (sudo apt-get install -y graphviz)")
    OUT.mkdir(parents=True, exist_ok=True)
    paths = []
    for ext in ("png", "svg"):
        p = OUT / f"{name}.{ext}"
        p.write_bytes(g.pipe(format=ext))
        paths.append(p)
    return paths


__all__ = ["ACCENT", "ACCENT_LIGHT", "GRAYS", "INK", "new", "accent", "plain", "external", "planned", "cluster",
           "render"]
