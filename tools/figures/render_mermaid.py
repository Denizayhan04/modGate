"""Render docs/mermaid/*.mmd to docs/figures/<name>_mermaid.{png,svg} with a local mermaid.js in headless Chrome.

The library is not in git. Fetch it once (its SHA-256 is checked before every run):
  curl -f --create-dirs -o tools/venvs/mermaid/mermaid.min.js \
    https://cdn.jsdelivr.net/npm/mermaid@11.12.0/dist/mermaid.min.js
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "tools" / "venvs" / "mermaid" / "mermaid.min.js"
LIB_SHA256 = "07e37dfa97b337ccc85365d57eddf99b9706f09db3b59b260d0333b23b343c4b"
SOURCES = {"sekil_4_1_mimari": "fig_4_1_mimari_mermaid", "sekil_4_3_gvisor": "fig_4_3_gvisor_mermaid",
           "sekil_4_4_karar_akisi": "fig_4_4_karar_akisi_mermaid"}
MAX_W, MAX_H = 1890, 2760                  # 16 cm x 23,4 cm at 300 dpi: fits an A4 text block with a caption

PAGE = """<!DOCTYPE html><meta charset="utf-8"><body style="margin:0;background:#fff"><div id="o"></div>
<script src="%(lib)s"></script><script>
(async () => {
  mermaid.initialize({startOnLoad: false, theme: "neutral", htmlLabels: false, fontFamily: "DejaVu Sans",
    themeVariables: {fontFamily: "DejaVu Sans", fontSize: "16px"},
    flowchart: {htmlLabels: false, wrappingWidth: 900, nodeSpacing: 30, rankSpacing: 36, padding: 10,
      subGraphTitleMargin: {top: 4, bottom: 14}}});
  const {svg} = await mermaid.render("d", %(src)s);
  const el = new DOMParser().parseFromString(svg, "text/html").querySelector("svg");
  const box = el.getAttribute("viewBox").split(/\\s+/).map(Number);
  const k = Math.min(%(w)d / box[2], %(h)d / box[3]);
  const w = Math.round(box[2] * k), h = Math.round(box[3] * k);
  el.setAttribute("width", w); el.setAttribute("height", h); el.removeAttribute("style");
  const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
  [["x", box[0]], ["y", box[1]], ["width", box[2]], ["height", box[3]], ["fill", "#ffffff"]]
    .forEach(([a, v]) => bg.setAttribute(a, v));
  el.insertBefore(bg, el.firstChild);
  const text = new XMLSerializer().serializeToString(el);
  const img = new Image();
  img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(text);
  await img.decode();
  const c = document.createElement("canvas"); c.width = w; c.height = h;
  c.getContext("2d").drawImage(img, 0, 0, w, h);
  const b64 = s => btoa(String.fromCharCode(...new TextEncoder().encode(s)));
  document.getElementById("o").innerHTML = `<pre id="svg">${b64(text)}</pre><pre id="png">${c.toDataURL()}</pre>`;
})().catch(e => { document.getElementById("o").textContent = "ERR " + e.message; });
</script>"""


def with_dpi(png: bytes, dpi: int = 300) -> bytes:
    """Insert a pHYs chunk after IHDR so the file prints at the intended size."""
    ppm = round(dpi / 0.0254)
    body = b"pHYs" + struct.pack(">IIB", ppm, ppm, 1)
    chunk = struct.pack(">I", 9) + body + struct.pack(">I", zlib.crc32(body))
    return png[:33] + chunk + png[33:]                 # 8 signature + 25 IHDR


def render(source: Path, name: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        page = Path(tmp) / "page.html"
        page.write_text(PAGE % {"lib": LIB.as_uri(), "src": json.dumps(source.read_text(encoding="utf-8")),
                                "w": MAX_W, "h": MAX_H}, encoding="utf-8")
        p = subprocess.run(["google-chrome", "--headless=new", "--disable-gpu", f"--user-data-dir={tmp}/profile",
                            "--host-resolver-rules=MAP * ~NOTFOUND", "--virtual-time-budget=20000", "--dump-dom",
                            page.as_uri()], capture_output=True, text=True, timeout=120, check=True)
    svg = re.search(r'<pre id="svg">([^<]+)</pre>', p.stdout)
    png = re.search(r'<pre id="png">data:image/png;base64,([^<]+)</pre>', p.stdout)
    if not svg or not png:
        raise SystemExit(f"{source.name}: not rendered: {re.findall(r'ERR [^<]+', p.stdout)[:1]}")
    out = ROOT / "docs" / "figures"
    (out / f"{name}.svg").write_bytes(base64.b64decode(svg.group(1)))
    (out / f"{name}.png").write_bytes(with_dpi(base64.b64decode(png.group(1))))
    print(name, struct.unpack(">II", (out / f"{name}.png").read_bytes()[16:24]))


def main() -> None:
    if hashlib.sha256(LIB.read_bytes()).hexdigest() != LIB_SHA256:
        raise SystemExit(f"unexpected SHA-256 for {LIB}")
    for stem, name in SOURCES.items():
        render(ROOT / "docs" / "mermaid" / f"{stem}.mmd", name)


if __name__ == "__main__":
    main()
