#!/usr/bin/env python3
"""Post-hoc analysis of the single PickleBall run (outside the frozen rule set; it only reads result files).

    python tools/analyze_pickleball.py results/pickleball-v2/results.json \
        [--manifest data/pickleball/MANIFEST.tsv] [--overlap data/pickleball/overlap.tsv] \
        [--table4-exclude data/pickleball/table4_exclude.txt] \
        [--out results/pickleball-v2/ANALYSIS.md]

Input is the ``results.json`` of ``modgate bench``; model files are never opened. ``--manifest`` and ``--overlap``
(path and digest lists written by ``tools/make_pickleball_manifest.py``) are optional and only used for the
duplicate-free and the overlap-free sensitivity tables.
``--table4-exclude`` (needs ``--manifest``) lists the 16 benign paths left out of the 84 + 252 subset. Stdlib only.
Nothing here changes a rule: the output is
descriptive (a rule change would make this run void for the new rule version).
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from math import comb
from pathlib import Path

DETECTOR, DETECTOR_NS, DETECTOR_STATIC, DETECTOR_DYNAMIC = (
    "modgate:detector", "modgate:detector+ns", "modgate:detector-static", "modgate:detector-dynamic")
GATE, GATE_STATIC = "modgate:gate", "modgate:gate-static"
VANILLA = ("picklescan", "modelscan", "fickling", "modelaudit")
STRICT_COLUMNS = ("error", "load_failed", "resource_limit", "coverage_missing")

# Published numbers, copied from the preregistration (data/interim/FREEZE.md); not re-measured here.
MODELSHIELD_N_POS, MODELSHIELD_N_NEG = 84, 252
MODELSHIELD = {  # tool: (TP, FP, F1 %), ModelShield preprint Table 4 (not peer reviewed)
    "PickleScan": (79, 16, 88.27), "ModelScan": (75, 16, 85.71), "PickleBall": (84, 51, 76.71),
    "ModelShield": (47, 0, 71.76), "ModelAudit": (82, 91, 63.81), "Fickling": (2, 252, 1.18)}
PICKLEBALL_PAPER = "benign yükleme %79,8; zararlı %100 blok; `weights_only` 95 FP"
OURS = {"PickleScan": "picklescan", "ModelScan": "modelscan", "Fickling": "fickling", "ModelAudit": "modelaudit"}


def confusion(files: list[dict], system: str) -> tuple[int, int, int, int]:
    tp = tn = fp = fn = 0
    for f in files:
        pos, pred = f["label"] == "malicious", bool(f["systems"][system]["positive"])
        tp += pos and pred
        fn += pos and not pred
        fp += (not pos) and pred
        tn += (not pos) and not pred
    return tp, tn, fp, fn


def f1_of(tp: int, fp: int, fn: int) -> float:
    return 2 * tp / (2 * tp + fp + fn) if tp else 0.0


def f1_system(files: list[dict], system: str) -> float:
    tp, _, fp, fn = confusion(files, system)
    return f1_of(tp, fp, fn)


def precision_recall(tp: int, fp: int, fn: int) -> tuple[float, float]:
    return (tp / (tp + fp) if tp + fp else 0.0), (tp / (tp + fn) if tp + fn else 0.0)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the discordant counts (binomial test with p = 0.5)."""
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def discordant(files: list[dict], a: str, b: str) -> tuple[int, int]:
    """(a right and b wrong, a wrong and b right), where right = the prediction equals the label."""
    only_a = only_b = 0
    for f in files:
        pos = f["label"] == "malicious"
        ra = bool(f["systems"][a]["positive"]) == pos
        rb = bool(f["systems"][b]["positive"]) == pos
        only_a += ra and not rb
        only_b += rb and not ra
    return only_a, only_b


def _quantile(sorted_values: list[float], q: float) -> float:
    return sorted_values[round(q * (len(sorted_values) - 1))]


def bootstrap(files: list[dict], systems: tuple[str, str], samples: int, seed: int) -> dict:
    """Percentile 95 % intervals of F1 per system and of the paired F1 difference (files drawn with replacement)."""
    y = [f["label"] == "malicious" for f in files]
    pred = {s: [bool(f["systems"][s]["positive"]) for f in files] for s in systems}
    rng = random.Random(seed)
    n = len(files)
    draws: dict[str, list[float]] = {s: [] for s in systems}
    diffs: list[float] = []
    for _ in range(samples):
        idx = rng.choices(range(n), k=n)
        f1s = []
        for s in systems:
            p = pred[s]
            tp = sum(1 for i in idx if y[i] and p[i])
            fp = sum(1 for i in idx if not y[i] and p[i])
            fn = sum(1 for i in idx if y[i] and not p[i])
            f1s.append(f1_of(tp, fp, fn))
            draws[s].append(f1s[-1])
        diffs.append(f1s[0] - f1s[1])
    out = {s: (_quantile(sorted(v), 0.025), _quantile(sorted(v), 0.975)) for s, v in draws.items()}
    out["diff"] = (_quantile(sorted(diffs), 0.025), _quantile(sorted(diffs), 0.975))
    return out


def pct(x: float, digits: int = 1) -> str:
    return f"{100 * x:.{digits}f}".replace(".", ",")


def short(path: str) -> str:
    return path.split("/pickleball/", 1)[-1]


# ---- sections ---------------------------------------------------------------------------------------------------

def section_header(meta: dict, n: int, samples: int, seed: int) -> str:
    return "\n".join([
        "# PickleBall rules-v2: sonuç sonrası analiz", "",
        f"Kaynak: `results/pickleball-v2/results.json` (git `{meta['git']['commit'][:12]}`, policy "
        f"{meta['policy']['version']}, frozen: {meta['policy']['frozen']}, manifest `{meta['manifest_sha256'][:12]}`, "
        f"{n} dosya). Bu belge `tools/analyze_pickleball.py` ile üretilir; yalnızca sonuç dosyasını okur, model "
        "dosyalarına dokunmaz. Açıklama amaçlıdır: hiçbir kural değişmedi (değişirse sürüm 3 olur ve bu sonuç v3 için "
        "geçerli sayılmaz).", "",
        f"Bootstrap: {samples} örnek, tohum {seed}, dosyalar yerine koyarak çekilir, yüzdelik %95 aralığı. Birim: "
        "dosya = model.", ""])


def _frac(k: int, n: int) -> str:
    return f"{k} / {n} (%{pct(k / n)})" if n else "0 / 0"


def _clean(f: dict) -> bool:
    return not any(f["detector_columns"].get(c) for c in STRICT_COLUMNS)


def section_scope(files: list[dict]) -> str:
    out = ["## 1. Kapsam: alarm yok kararlarının ne kadarı gerçekten incelendi?", "",
           "`opcode tamamlandı` = detector-static satırının `covered` değeri: opcode analizcisi dosya için `scanned` "
           "sinyali yazdı ve statik aşama bitti. (Analizci sürümü `opcode@2`; ön kayıttaki `opcode@1` yazımı eskidir.) "
           "`observe tamamlandı` = sandbox gözlemi (`pickle` ve `pytorch_zip` için) bitti. `Temiz` = ikisi de tamam ve "
           "dosyada `error`, `load_failed`, `resource_limit`, `coverage_missing` sütunlarından hiçbiri yok.", "",
           "| Etiket | Dosya | opcode tamamlandı | observe tamamlandı | ikisi de | ikisi de ve temiz |",
           "|---|---:|---:|---:|---:|---:|"]
    for label in ("malicious", "benign"):
        sub = [f for f in files if f["label"] == label]
        op = [f for f in sub if f["systems"][DETECTOR_STATIC]["covered"]]
        obs = [f for f in sub if f["systems"][DETECTOR_DYNAMIC]["covered"]]
        both = [f for f in op if f["systems"][DETECTOR_DYNAMIC]["covered"]]
        clean = [f for f in both if _clean(f)]
        out.append(f"| {label} | {len(sub)} | {_frac(len(op), len(sub))} | {_frac(len(obs), len(sub))} | "
                   f"{_frac(len(both), len(sub))} | {_frac(len(clean), len(sub))} |")
    out += ["", "`modgate:detector` (ana satır, isim alanı kuralı kapalı) alarm vermeyen dosyalar, opcode durumuna "
            "göre:", "", "| Karar | opcode tamamlandı | opcode tamamlanmadı | Toplam |", "|---|---:|---:|---:|"]
    groups = {}
    for kind, label in (("TN (benign, alarm yok)", "benign"), ("FN (zararlı, alarm yok)", "malicious")):
        sub = [f for f in files if f["label"] == label and not f["systems"][DETECTOR]["positive"]]
        ok = [f for f in sub if f["systems"][DETECTOR_STATIC]["covered"]]
        groups[label] = (sub, ok)
        out.append(f"| {kind} | {len(ok)} | {len(sub) - len(ok)} | {len(sub)} |")
    tn, tn_ok = groups["benign"]
    tn_both = [f for f in tn_ok if f["systems"][DETECTOR_DYNAMIC]["covered"]]
    tn_clean = [f for f in tn_both if _clean(f)]
    behaviour_gap = [f for f in tn_ok if f["detector_columns"].get("load_failed") or f["detector_columns"].get("error")]
    skipped = [f for f in tn if not f["systems"][DETECTOR_STATIC]["covered"]]
    out += ["",
            f"Gerçekten incelenmiş TN: yalnızca opcode ile **{len(tn_ok)} / {len(tn)}** "
            f"(%{pct(len(tn_ok) / len(tn))}); "
            f"opcode ve observe birlikte **{len(tn_both)}** (%{pct(len(tn_both) / len(tn))}); bunlardan hata, yükleme "
            f"hatası ve kaynak sınırı da olmayan **{len(tn_clean)}** (%{pct(len(tn_clean) / len(tn))}). opcode'u "
            f"tamamlanan TN'lerin {len(behaviour_gap)} tanesinde `error` veya `load_failed` var: statik bakış tamam, "
            "davranış gözlemi eksik.", "",
            f"opcode'un tamamlanmadığı {len(skipped)} benign dosyada: "
            f"{sum(1 for f in skipped if f['detector_columns'].get('error'))} `error`, "
            f"{sum(1 for f in skipped if f['detector_columns'].get('resource_limit'))} `resource_limit`, "
            f"{sum(1 for f in skipped if f['detector_columns'].get('coverage_missing'))} `coverage_missing`.", "",
            "Yorum: ana satırın FP = 0 sonucu, statik açıdan, benign dosyaların büyük çoğunluğunda gerçek bir "
            "incelemeye dayanıyor. Davranış gözlemi gerektiren bir iddia için dayanak daha küçük bir kümedir "
            "(`temiz`). "
            "Zararlı dosyalarda opcode ve observe durumu yukarıdaki tabloda; kaçan dosyalar için bkz. bölüm 2.", ""]
    return "\n".join(out)


def explain(f: dict) -> list[str]:
    s, cols = f["systems"], f["detector_columns"]
    gate_reasons = " ".join(s[GATE_STATIC].get("reasons", []))
    why = []
    if cols.get("code_object"):
        why.append("opcode CRITICAL `dangerous_import` buldu, ama import bir code-object kurucusu (cloudpickle/dill "
                   "türü); profil bunları alarm saymaz (cloudpickle ile kaydedilmiş benign modeller yaygın). Tam kapı "
                   "(`gate`) bu dosyayı yine reddetti, yalnızca detector profili kaçırdı")
    elif "opcode@2 unknown_import" in gate_reasons:
        why.append("opcode yalnızca SUSPICIOUS `unknown_import` üretti (global kara listede değil, CRITICAL değil); "
                   "alarm yalnızca CRITICAL `dangerous_import` ile verilir")
    if cols.get("unlisted_core_import") and s[DETECTOR_NS]["positive"]:
        why.append("isim alanı kuralı açık olsaydı (`detector+ns`) `unlisted_core_import` ile yakalanırdı")
    if cols.get("load_failed"):
        why.append("sandbox gözlemi yüklemeyi tamamlayamadı (`load_failed`), davranış alarmı için veri yok")
    if cols.get("external_critical"):
        why.append("harici tarayıcıların CRITICAL bulgusu (`external_critical`) detector profilinde alarm değildir")
    return why


def section_fn(files: list[dict]) -> str:
    fns = [f for f in files if f["label"] == "malicious" and not f["systems"][DETECTOR]["positive"]]
    out = [f"## 2. Kaçan zararlı dosyalar (`modgate:detector`, {len(fns)} FN)", "",
           "Kaynak yalnızca `results.json`: dosya başına bulgunun kanıtı (hangi global) kayıtlı değildir, "
           "`gate-static` gerekçeleri en fazla 6 satırdır. Daha fazlası için koşuyu yinelemek gerekir; bu, tek koşu "
           "ilkesine "
           "aykırıdır.", ""]
    for f in fns:
        s = f["systems"]
        flags = ", ".join(c for c, v in f["detector_columns"].items() if v) or "yok"
        vanilla = ", ".join(
            f"{n} {'işaretledi' if s[n]['positive'] else 'işaretlemedi'} ({s[n]['outcome']})" for n in VANILLA)
        gs, g = s[GATE_STATIC], s[GATE]
        out += [f"### `{short(f['path'])}`", "",
                f"- Biçim: `{f['format']}`. Detector sütunları: {flags}.",
                f"- Vanilla tarayıcılar: {vanilla}.",
                f"- Statik kapı (`gate-static`): {gs['outcome']}; {'; '.join(gs.get('reasons', [])) or 'gerekçe yok'}.",
                f"- Tam kapı (`gate`): {g['outcome']}; {'; '.join(g.get('reasons', [])) or '-'}.",
                "- Neden alarm yok: " + ("; ".join(explain(f)) or "sonuç dosyasından belirlenemedi") + ".", ""]
    return "\n".join(out)


def f1_row(files: list[dict], system: str) -> str:
    tp, tn, fp, fn = confusion(files, system)
    p, r = precision_recall(tp, fp, fn)
    return f"| {system} | {tp} | {tn} | {fp} | {fn} | {pct(p)} | {pct(r)} | {pct(f1_of(tp, fp, fn))} |"


def p_text(p: float) -> str:
    return f"{p:.3g}".replace(".", ",")


def section_stats(files: list[dict], samples: int, seed: int, dedup: list[dict] | None) -> str:
    pair = (DETECTOR, "picklescan")
    ci = bootstrap(files, pair, samples, seed)
    only_det, only_ps = discordant(files, DETECTOR, "picklescan")
    out = ["## 3. Güven aralıkları ve eşleşmiş test", "",
           "| Sistem | F1 % | %95 aralık (bootstrap) |", "|---|---:|---|"]
    for s in pair:
        out.append(f"| {s} | {pct(f1_system(files, s))} | {pct(ci[s][0])} – {pct(ci[s][1])} |")
    diff = f1_system(files, DETECTOR) - f1_system(files, "picklescan")
    out += ["", f"F1 farkı (detector − picklescan): {pct(diff)} puan; eşleşmiş bootstrap %95 aralığı "
                f"{pct(ci['diff'][0])} – {pct(ci['diff'][1])} puan.", "",
            "McNemar (tam binom, iki yönlü; doğru = tahmin etiketle aynı): yalnızca detector doğru "
            f"**{only_det}**, yalnızca picklescan doğru **{only_ps}**; "
            f"p = {p_text(mcnemar_exact(only_det, only_ps))}.", ""]
    if dedup is not None:
        ci2 = bootstrap(dedup, pair, samples, seed)
        a, b = discordant(dedup, DETECTOR, "picklescan")
        cells = "; ".join(f"{s} {pct(f1_system(dedup, s))} ({pct(ci2[s][0])} – {pct(ci2[s][1])})" for s in pair)
        out += [f"Duyarlılık: aynı SHA-256'lı dosyalar tek sayılırsa ({len(dedup)} dosya) F1 ve aralıkları: {cells}; "
                f"McNemar {a} / {b}, p = {p_text(mcnemar_exact(a, b))}.", ""]
    out += ["Sınırlar: dosyalar bağımsız çekilir, ama aynı depodan gelen dosyalar ilişkili olabilir. Zararlı sınıfta "
            "yalnızca 84 dosya var, bu yüzden recall aralığı geniştir. Ön kayıttaki ana metrik F1'dir.", ""]
    return "\n".join(out)


def section_overlap(files: list[dict], overlap_paths: set[str]) -> str:
    rest = [f for f in files if f["path"] not in overlap_paths]
    out = ["## 4. Dev ile çakışan dosyalar çıkarılırsa", "",
           f"Ön kayıt: birincil sonuç tam sette; çakışan {len(files) - len(rest)} dosya çıkarılmış tablo ayrıca. "
           f"Kalan: {len(rest)} dosya.", "",
           "| Sistem | TP | TN | FP | FN | P % | R % | F1 % |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    out += [f1_row(rest, s) for s in (DETECTOR, DETECTOR_NS, *VANILLA)]
    return "\n".join(out) + "\n"


def read_exclude(path: Path) -> list[str]:
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()]
    return [ln for ln in lines if ln and not ln.startswith("#")]


def table4_split(files: list[dict], manifest: list[dict], exclude: list[str],
                 expected: int = 16) -> tuple[list[dict], list[dict]]:
    """(kept, removed). Fail closed: every listed path must be one benign manifest entry and one result file."""
    if len(exclude) != expected or len(set(exclude)) != expected:
        raise ValueError(f"the exclude list needs {expected} distinct paths, found {len(set(exclude))}")
    listed = [short(r["path"]) for r in manifest if r["label"] == "benign"]
    for p in exclude:
        if listed.count(p) != 1:
            raise ValueError(f"not exactly once among the benign manifest entries: {p}")
    removed = [f for f in files if short(f["path"]) in set(exclude)]
    if len(removed) != expected or any(f["label"] != "benign" for f in removed):
        raise ValueError(f"the result file holds {len(removed)} of the {expected} listed benign paths")
    return [f for f in files if short(f["path"]) not in set(exclude)], removed


def section_table4(kept: list[dict], removed: list[dict]) -> str:
    n_pos = sum(1 for f in kept if f["label"] == "malicious")
    out = [f"## 6. Tablo 4 alt kümesi ({n_pos} zararlı + {len(kept) - n_pos} benign)", "",
           "**Alt küme koşudan sonra, yalnızca Tablo 4 ve dosya yollarıyla tanımlandı** "
           "(`data/pickleball/table4_exclude.txt`). Ön kayıtta yoktur; birincil sonuç tam settir. Koşu yinelenmedi, "
           "kural değişmedi.", "",
           f"| Sistem | TP | TN | FP | FN | FPR % | FNR % | F1 % | Çıkarılan {len(removed)} dosyada alarm |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for s in kept[0]["systems"]:
        tp, tn, fp, fn = confusion(kept, s)
        alarms = sum(bool(f["systems"][s]["positive"]) for f in removed)
        out.append(f"| {s} | {tp} | {tn} | {fp} | {fn} | {pct(fp / (fp + tn))} | {pct(fn / (fn + tp))} | "
                   f"{pct(f1_of(tp, fp, fn))} | {alarms} |")
    return "\n".join(out) + "\n"


def section_compare(files: list[dict], has_table4: bool = False) -> str:
    n_neg = sum(1 for f in files if f["label"] == "benign")
    out = ["## 5. Yayınlarla kıyas", "",
           "Yayın sayıları ön kayıttan (`data/interim/FREEZE.md`) aktarılmıştır; yeniden ölçülmemiştir. ModelShield "
           f"Tablo 4 **hakemli olmayan bir ön baskıdır** ve {MODELSHIELD_N_POS} zararlı, {MODELSHIELD_N_NEG} benign "
           f"dosya üzerindendir (yayın F1'leri bu sayılarla yeniden hesaplanınca tutuyor). Bizim koşuda benign {n_neg} "
           "dosya var (aynı kalıplar, 16 fazla; FREEZE.md manifest notu), bu yüzden FP sayıları birebir "
           "karşılaştırılamaz."
           + (" 84 + 252 alt kümesi için bkz. bölüm 6." if has_table4 else "")
           + " Araç sürümleri de farklıdır (eski sürümler koşulmadı).", "",
           "| Araç | Yayın TP | Yayın FP | Yayın F1 % | Bizim TP | Bizim FP | Bizim F1 % |",
           "|---|---:|---:|---:|---:|---:|---:|"]
    for name, (tp, fp, published) in MODELSHIELD.items():
        recomputed = 100 * f1_of(tp, fp, MODELSHIELD_N_POS - tp)
        assert abs(recomputed - published) < 0.01, (name, recomputed, published)
        ours = "| - | - | -"
        if name in OURS:
            otp, _, ofp, ofn = confusion(files, OURS[name])
            ours = f"| {otp} | {ofp} | {pct(f1_of(otp, ofp, ofn), 2)}"
        out.append(f"| {name} | {tp} | {fp} | {published:.2f} {ours} |".replace(".", ","))
    for s in (DETECTOR, DETECTOR_NS):
        tp, _, fp, fn = confusion(files, s)
        out.append(f"| {s} (ModGate) | - | - | - | {tp} | {fp} | {pct(f1_of(tp, fp, fn), 2)} |")
    tp, tn, fp, fn = confusion(files, DETECTOR)
    gate_tp, gate_tn, gate_fp, gate_fn = confusion(files, GATE)
    exact, close, far = [], [], []
    for name, tool in OURS.items():
        otp, _, ofp, _ = confusion(files, tool)
        dtp, dfp = otp - MODELSHIELD[name][0], ofp - MODELSHIELD[name][1]
        note = f"{name} ({otp}/{ofp} karşı {MODELSHIELD[name][0]}/{MODELSHIELD[name][1]})"
        (exact if dtp == dfp == 0 else close if abs(dtp) <= 2 and abs(dfp) <= 2 else far).append(note)
    out += ["", "Doğrulama (TP/FP, bizim karşı yayın): "
            + "; ".join(f"{label}: {', '.join(v)}" for label, v in
                        (("birebir aynı", exact), ("1-2 dosya farkla yakın", close), ("belirgin farklı", far)) if v)
            + ". Belirgin farklı çıkan araçların sonucu sürüme ve çalıştırma ayarına bağlı görünüyor; yayınla kıyas "
            "onlar için bilgi amaçlıdır.", "",
        f"PickleBall makalesi: {PICKLEBALL_PAPER}. `modgate:detector`: benign dosyalarda alarm vermeme oranı "
        f"%{pct(tn / (tn + fp))} (FP = {fp}), zararlılarda alarm oranı %{pct(tp / (tp + fn))}. Tam kapı (`gate`): "
        f"zararlı bloklama oranı %{pct(gate_tp / (gate_tp + gate_fn))}, ama {gate_fp} / {n_neg} benign dosya "
        "reddedildi "
        f"(geçen {gate_tn}, %{pct(gate_tn / n_neg)}); sandbox bazı dosyalarda başarısız olduğu için (`results.md` "
        "uyarısı) bu satır geçerli bir tam hat sonucu sayılmaz. Makalenin ölçütü (yükleme sırasında uygulanan politika "
        "altında benign yüklenebilirliği) bizimkinden (alarm ve karar) farklıdır; yan yana verilirken bu "
        "belirtilmelidir.", ""]
    return "\n".join(out)


# ---- io ---------------------------------------------------------------------------------------------------------

def read_tsv(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def deduplicate(files: list[dict], manifest: list[dict]) -> list[dict]:
    digest = {r["path"]: r["sha256"] for r in manifest}
    seen, out = set(), []
    for f in files:
        h = digest.get(f["path"])
        if h is None:
            raise ValueError(f"not in the manifest: {f['path']}")
        if h not in seen:
            seen.add(h)
            out.append(f)
    return out


def build(report: dict, samples: int, seed: int, manifest: list[dict] | None = None,
          overlap: list[dict] | None = None, exclude: list[str] | None = None) -> str:
    files = report["files"]
    parts = [section_header(report["meta"], len(files), samples, seed), section_scope(files), section_fn(files),
             section_stats(files, samples, seed, deduplicate(files, manifest) if manifest else None)]
    if overlap is not None:
        parts.append(section_overlap(files, {r["path"] for r in overlap}))
    parts.append(section_compare(files, exclude is not None))
    if exclude is not None:
        if manifest is None:
            raise ValueError("the Table 4 subset needs the manifest")
        parts.append(section_table4(*table4_split(files, manifest, exclude)))
    return "\n".join(parts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", type=Path)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--overlap", type=Path)
    ap.add_argument("--table4-exclude", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--samples", type=int, default=10000)
    ap.add_argument("--seed", type=int, default=20261222)
    args = ap.parse_args(argv)
    report = json.loads(args.results.read_text(encoding="utf-8"))
    text = build(report, args.samples, args.seed, read_tsv(args.manifest) if args.manifest else None,
                 read_tsv(args.overlap) if args.overlap else None,
                 read_exclude(args.table4_exclude) if args.table4_exclude else None)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
