"""Figure 4.1: overall architecture. Follows the code: intake -> scan -> decide -> (sandbox) -> convert -> sign.

Facts used: status machine in registry.TRANSITIONS (QUARANTINED, SCANNING, CONVERTING, SIGNING, RELEASED, REJECTED),
format detection is part of intake (formats.py is called by intake.py), the four external scanners run as
subprocesses in their own virtualenvs next to the in-process opcode analyzer, the conversion itself runs in the
sandbox (``convert`` mode) and ``convert.finalize`` only re-verifies its output, ``sign`` writes the release
directory and signature but leaves the intake in SIGNING; publishing (zot + ORAS) and the admission webhook do not
exist yet.
"""
from __future__ import annotations

from gv import GRAYS, accent, cluster, external, new, plain, planned, render


def main() -> list:
    g = new("TB", nodesep="0.40", ranksep="0.55")
    external(g, "in", "Model dosyası / dizini\n(güvenilmeyen kaynak)")

    c = cluster(g, "intake", "Karantina ve kayıt  (intake) · durum: QUARANTINED")
    accent(c, "intake", "Karantinaya kopyala (salt okunur), SHA-256\n"
                       "kayıt defteri (SQLite), bilinen kötü hash denetimi")
    accent(c, "fmt", "Biçim tespiti\n(yalnızca bayt okur, dosya yüklenmez)")
    c.edge("intake", "fmt")
    g.subgraph(c)

    s = cluster(g, "static", "Statik analiz  (scan) · durum: SCANNING")
    accent(s, "opcode", "opcode\n(kendi analizcimiz)")
    for name, label in (("ps", "picklescan"), ("ms", "modelscan"), ("fk", "fickling"), ("ma", "modelaudit")):
        external(s, name, label)
    g.subgraph(s)

    accent(g, "decide", "Karar katmanı  (decide)\nACCEPT · CONVERT_ONLY · NEEDS_DYNAMIC · REJECT", margin="0.2,0.12")

    sb = cluster(g, "sb", "gVisor sandbox  (kök sarmalayıcı üzerinden)")
    accent(sb, "sandbox", "convert modu: weights_only yükleme,\nsafetensors yazma, davranış gözlemi")
    g.subgraph(sb)

    plain(g, "reject", "REJECTED\nreddet, hash engellenir", color=GRAYS[0], penwidth="1.6")
    accent(g, "convert", "Dönüşüm doğrulaması  (convert) · durum: CONVERTING\n"
                       "çıktının hash'i ve eşdeğerliği yeniden denetlenir, model yüklenmez")
    accent(g, "sign", "İmzalama  (sign) · durum: SIGNING\nOpenSSF model_signing, attestation, release dizini")
    planned(g, "release", "Yayın (zot + ORAS) ve Kubernetes\nadmission webhook · planlanan")

    with g.subgraph() as bottom:
        bottom.attr(rank="sink")
        accent(bottom, "audit", "Denetim günlüğü: hash zincirli JSONL (her durum geçişi ve karar kaydedilir)")

    g.edge("in", "intake")
    g.edge("fmt", "opcode")
    for tool in ("ps", "ms", "fk", "ma"):
        g.edge("fmt", tool)
    for src in ("opcode", "ps", "ms", "fk", "ma"):
        g.edge(src, "decide", label="sinyal" if src == "opcode" else "")
    g.edge("decide", "sandbox", label="NEEDS_DYNAMIC", constraint="true")
    g.edge("sandbox", "decide", label="bulgular", constraint="false")
    g.edge("decide", "reject", label="REJECT")
    g.edge("decide", "convert", label="CONVERT_ONLY")
    g.edge("sandbox", "convert", label="safetensors çıktısı", style="dashed")
    g.edge("decide", "sign", label="ACCEPT (safetensors, metin)", constraint="false")
    g.edge("convert", "sign")
    g.edge("convert", "reject", label="doğrulanamadı", style="dashed", constraint="false")
    g.edge("sign", "release", style="dashed")
    for step in ("intake", "decide", "convert", "sign"):
        g.edge(step, "audit", style="dotted", arrowhead="none", color=GRAYS[2], constraint="false")
    return render(g, "fig_4_1_mimari")


if __name__ == "__main__":
    print(*main(), sep="\n")
