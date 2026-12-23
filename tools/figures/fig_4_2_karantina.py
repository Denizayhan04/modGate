"""Figure 4.2: the real output of the intake (quarantine and registration) step, as a terminal picture.

The script runs the commands below for real, on a harmless benign development file, in a throwaway store that it
removes afterwards, and renders the captured output untouched (nothing is cut) through rich (record -> SVG) and
cairosvg (SVG -> PNG). Only personal data is shortened: the home directory becomes ``~`` and the user name
``kullanici``. Output goes to docs/figures/ as fig_4_2_karantina.{png,svg}.
"""
from __future__ import annotations

import getpass
import io
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import cairosvg
from common import OUT, ROOT, WIDTH_IN
from render_mermaid import with_dpi
from rich.console import Console
from rich.terminal_theme import TerminalTheme
from rich.text import Text

SAMPLE = "data/dev/safepickle/pickle-curated/files/benign/0294_model.pkl"      # benign, label never disputed
STORE = "./demo-store"                                                          # relative to the repo root
COLUMNS = 96
LIGHT = TerminalTheme((255, 255, 255), (34, 34, 34),                            # white background, near-black text
                      [(34, 34, 34), (165, 29, 45), (20, 110, 45), (140, 90, 0), (11, 110, 153), (120, 50, 140),
                       (0, 110, 110), (90, 90, 90)])


def run(args: list[str]) -> tuple[str, int]:
    """Run ``modgate <args>`` from the repo root; stdout and stderr in the order the terminal would show them."""
    exe = ROOT / ".venv" / "bin" / "modgate"
    p = subprocess.run([str(exe), "--store", STORE, *args], cwd=ROOT, capture_output=True, text=True, check=False)
    return p.stdout + p.stderr, p.returncode


def shell_wrap(command: str, limit: int = 80) -> str:
    """Break a long command line before its last word with a shell line continuation (same command)."""
    if len(command) <= limit:
        return command
    head, _, last = command.rpartition(" ")
    return f"{head} \\\n    {last}"


def anonymise(text: str) -> str:
    text = text.replace(str(Path.home()), "~")
    return re.sub(rf"\b{re.escape(getpass.getuser())}\b", "kullanici", text)


def remove_store(path: Path) -> None:
    """The quarantine is read-only by design; make our own throwaway copy writable before removing it."""
    for dirpath, dirnames, _ in os.walk(path):
        os.chmod(dirpath, 0o700)
        for d in dirnames:
            os.chmod(Path(dirpath) / d, 0o700)
    shutil.rmtree(path)


def capture() -> tuple[list[tuple[str, str]], list[str]]:
    store = ROOT / STORE
    if store.exists():
        raise SystemExit(f"refusing to reuse {store}")
    steps: list[tuple[str, str]] = []
    notes: list[str] = []
    try:
        out, code = run(["intake", SAMPLE])
        notes.append(f"modgate --store {STORE} intake {SAMPLE}: exit {code}")
        steps.append((f"modgate --store {STORE} intake {SAMPLE}", out))
        intake_id = out.split()[0]
        out2, code2 = run(["show", intake_id])
        notes.append(f"modgate --store {STORE} show {intake_id}: exit {code2}")
        steps.append((f"modgate --store {STORE} show {intake_id}", out2))
    finally:
        if store.exists():
            remove_store(store)
    return steps, notes


def render(steps: list[tuple[str, str]]) -> list[Path]:
    console = Console(record=True, width=COLUMNS, file=io.StringIO(), force_terminal=True, color_system="truecolor")
    for command, output in steps:
        prompt = Text()
        prompt.append("$ ", style="bold green")
        prompt.append(shell_wrap(anonymise(command)), style="bold")
        body = anonymise(output).rstrip("\n")
        widest = max(len(line) for line in (prompt.plain + "\n" + body).splitlines())
        assert widest <= COLUMNS, f"a line of {widest} characters would be cut at {COLUMNS} columns"
        console.print(prompt, soft_wrap=True)
        console.print(Text(body), soft_wrap=True)                                   # as captured, nothing reflowed
        console.print()
    svg = console.export_svg(theme=LIGHT, title="", font_aspect_ratio=0.6)
    svg = svg.replace("Fira Code", "DejaVu Sans Mono")      # no web font offline: use the monospace face installed here
    frame = 'stroke="rgba(255,255,255,0.35)"'                      # rich's window border, invisible on white
    assert frame in svg
    svg = svg.replace(frame, 'stroke="#B9B9B9"')
    OUT.mkdir(parents=True, exist_ok=True)
    svg_path, png_path = OUT / "fig_4_2_karantina.svg", OUT / "fig_4_2_karantina.png"
    svg_path.write_text(svg, encoding="utf-8")
    cairosvg.svg2png(bytestring=svg.encode("utf-8"), write_to=str(png_path), output_width=round(WIDTH_IN * 300))
    png_path.write_bytes(with_dpi(png_path.read_bytes()))
    return [png_path, svg_path]


def main() -> list[Path]:
    steps, notes = capture()
    print(*notes, sep="\n", file=sys.stderr)
    return render(steps)


if __name__ == "__main__":
    print(*main(), sep="\n")
