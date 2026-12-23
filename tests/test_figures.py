"""The thesis figure scripts: helpers and the data figures, run in the separate figures virtualenv (not the core)."""
from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
VENV_PYTHON = ROOT / "tools" / "venvs" / "figures" / "bin" / "python"
FIGURES = ROOT / "docs" / "figures"
MAX_WIDTH_PX = 1890                       # 16 cm at 300 dpi


def png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", data[16:24])


def in_venv(code: str, **env) -> str:
    p = subprocess.run([str(VENV_PYTHON), "-I", "-c", f"import sys; sys.path.insert(0, 'tools/figures')\n{code}"],
                       cwd=ROOT, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", **env}, check=False)
    assert p.returncode == 0, p.stderr
    return p.stdout


needs_venv = pytest.mark.skipif(not VENV_PYTHON.exists(), reason="run tools/setup_figures.sh first")


def test_every_committed_figure_has_both_formats_and_fits_the_page():
    pngs = sorted(FIGURES.glob("*.png"))
    for png in pngs:
        assert png.with_suffix(".svg").is_file(), f"{png.name} has no SVG"
        assert png_size(png)[0] <= MAX_WIDTH_PX, f"{png.name} is wider than 16 cm at 300 dpi"
    for svg in FIGURES.glob("*.svg"):
        assert svg.with_suffix(".png").is_file(), f"{svg.name} has no PNG"


@needs_venv
def test_helpers():
    out = in_venv("""
import common, fig_5_3_coverage as cov, fig_4_2_karantina as term
print(common.tr(98.2), common.tr(3.571428, 2), common.tr(0, 0))
print(cov.observe_status({"detector_columns": {"resource_limit": True, "error": True, "load_failed": True}}))
print(cov.observe_status({"detector_columns": {"error": True, "load_failed": True}}))
print(cov.observe_status({"detector_columns": {"load_failed": True}}))
print(cov.observe_status({"detector_columns": {}}))
print(repr(term.shell_wrap("modgate intake a")), repr(term.shell_wrap("x " * 50 + "last")))
print(common.f1(6, 0, 1), common.f1(0, 3, 3))
""").splitlines()
    assert out[0] == "98,2 3,57 0"
    assert out[1:5] == ["resource_limit", "error", "load_failed", "hatasız"]
    assert out[5].startswith("'modgate intake a' ") and "\\\\\\n    last" in out[5]
    assert float(out[6].split()[0]) == pytest.approx(12 / 13) and out[6].endswith("0.0")


@needs_venv
def test_data_figures_are_built_from_the_result_files(tmp_path):
    out = in_venv("""
import fig_5_1_venn, fig_5_2_f1, fig_5_3_coverage, fig_5_4_scatter
for m in (fig_5_1_venn, fig_5_2_f1, fig_5_3_coverage, fig_5_4_scatter):
    for p in m.main():
        print(p.name)
""", MODGATE_FIGURES_OUT=str(tmp_path))
    names = sorted(out.split())
    assert names == sorted(f"{n}.{e}" for n in ("fig_5_1_venn", "fig_5_2_f1", "fig_5_3_kapsam", "fig_5_4_dagilim")
                           for e in ("png", "svg"))
    for n in names:
        assert (tmp_path / n).stat().st_size > 1000
    for png in tmp_path.glob("*.png"):
        assert 1880 <= png_size(png)[0] <= MAX_WIDTH_PX              # 16 cm, 300 dpi


def test_no_figure_script_touches_held_out_data_or_model_files():
    for script in (ROOT / "tools" / "figures").glob("*.py"):
        text = script.read_text(encoding="utf-8")
        assert "data/heldout" not in text and "/data/heldout" not in text, script.name
        assert "pickle.load" not in text and "torch.load" not in text, script.name


def test_every_mermaid_source_is_rendered_and_prints_at_300_dpi():
    sys.path.insert(0, str(ROOT / "tools" / "figures"))
    try:
        import render_mermaid as rm
    finally:
        sys.path.pop(0)
    assert set(rm.SOURCES) == {p.stem for p in (ROOT / "docs" / "mermaid").glob("*.mmd")}
    for name in rm.SOURCES.values():
        width, height = png_size(FIGURES / f"{name}.png")
        assert width <= rm.MAX_W and height <= rm.MAX_H
        assert b"pHYs" in (FIGURES / f"{name}.png").read_bytes()[:64]
        assert "<foreignObject" not in (FIGURES / f"{name}.svg").read_text(encoding="utf-8")
    fake = b"\x89PNG\r\n\x1a\n" + bytes(25) + b"rest"
    assert rm.with_dpi(fake)[37:41] == b"pHYs" and rm.with_dpi(fake).endswith(b"rest")


def test_quarantine_picture_is_on_white_and_shows_no_personal_path():
    svg = (FIGURES / "fig_4_2_karantina.svg").read_text(encoding="utf-8")
    assert 'fill="#ffffff"' in svg and "/home/" not in svg
