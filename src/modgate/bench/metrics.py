"""Pure benchmark arithmetic and table rendering (no I/O)."""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass

from ..decide import Verdict

# How ModGate's verdicts are split into table columns.
DETECTED, FAIL_CLOSED, BY_MODE = "REJ:detected", "REJ:fail-closed", "REJ:by-mode"
RELEASED = {Verdict.ACCEPT.value, Verdict.CONVERT_ONLY.value}


def outcome(decision) -> str:
    """The column of a single-file decision (see decide/)."""
    if decision.verdict is not Verdict.REJECT:
        return decision.verdict.value
    if any(f.block_hash for f in decision.files):       # set exactly for authoritative CRITICAL
        return DETECTED
    if not decision.reasons and all("static_only mode" in f.reasons for f in decision.files):
        return BY_MODE
    return FAIL_CLOSED


def corrected_label(row: dict) -> str:
    """The proposed label of a disputed row, else the original one (``label`` itself is never edited)."""
    dispute = (row.get("label_dispute") or "").strip()
    return dispute.partition(":")[0].strip() if dispute else row["label"]


@dataclass
class Observation:
    """One system on one file. ``positive``: the file is blocked / flagged. ``detected``: positive because the
    tool found something (not a fail-closed refusal). ``covered``: the tool produced a definitive result."""
    positive: bool
    detected: bool
    covered: bool
    ms: int
    outcome: str = ""


def modgate_observation(decision, ms: int) -> Observation:
    o = outcome(decision)
    return Observation(positive=decision.verdict.value not in RELEASED, detected=o == DETECTED,
                       covered=o in (DETECTED, Verdict.ACCEPT.value, Verdict.CONVERT_ONLY.value), ms=ms, outcome=o)


def vanilla_observation(raw, ms: int, finding_exit: int = 1) -> Observation:
    """A plain tool run: exit ``finding_exit`` = positive, 0 = clean; anything else is "no result" (not positive)."""
    ok = raw.status == "ok" and raw.exit_code in (0, finding_exit)
    positive = ok and raw.exit_code == finding_exit
    label = f"exit {raw.exit_code}" if raw.status == "ok" else raw.status
    return Observation(positive=positive, detected=positive, covered=ok, ms=ms, outcome=label)


def ratio(n: float, d: float) -> float | None:
    return n / d if d else None


def percentile(values: list[int], q: float) -> float | None:
    """Nearest-rank percentile."""
    if not values:
        return None
    s = sorted(values)
    return float(s[max(0, math.ceil(q * len(s)) - 1)])


def timing(values: list[int]) -> dict[str, float | None]:
    if not values:
        return {"mean": None, "median": None, "p90": None, "max": None}
    return {"mean": statistics.fmean(values), "median": float(statistics.median(values)),
            "p90": percentile(values, 0.9), "max": float(max(values))}


def summarize(pairs: list[tuple[str, Observation]]) -> dict:
    """``pairs``: (true label, observation). ``malicious`` is the positive class.

    TP counts every blocked malicious file; ``tp_detected`` / ``tp_fail_closed`` split it. ``recall_detect`` leaves the
    fail-closed refusals out, i.e. what the tool itself found."""
    mal = [o for lab, o in pairs if lab == "malicious"]
    ben = [o for lab, o in pairs if lab != "malicious"]
    tp, fn = sum(o.positive for o in mal), sum(not o.positive for o in mal)
    fp, tn = sum(o.positive for o in ben), sum(not o.positive for o in ben)
    tp_det = sum(o.detected for o in mal)
    p, r = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = ratio(2 * p * r, p + r) if p is not None and r is not None else None
    return {"n": len(pairs), "malicious": len(mal), "benign": len(ben), "TP": tp, "TN": tn, "FP": fp, "FN": fn,
            "precision": p, "recall": r, "f1": f1, "tp_detected": tp_det, "tp_fail_closed": tp - tp_det,
            "recall_detect": ratio(tp_det, len(mal)), "fp_fail_closed": sum(o.positive and not o.detected for o in ben),
            "coverage": ratio(sum(o.covered for _, o in pairs), len(pairs)),
            "time_ms": timing([o.ms for _, o in pairs])}


def _pct(x: float | None) -> str:
    return "-" if x is None else f"{100 * x:.1f}"


def _ms(x: float | None) -> str:
    return "-" if x is None else f"{x:.0f}"


HEADER = ["Tool", "TP", "TN", "FP", "FN", "P %", "R %", "F1 %", "R(detect) %", "TP detected", "TP fail-closed",
          "Coverage %", "mean ms", "median ms", "p90 ms", "max ms"]


def table(rows: dict[str, dict]) -> str:
    """Markdown table in the layout of ModelShield Table 4 (confusion counts, P/R/F1, coverage, time), with
    ModGate's two extra columns that keep detection apart from fail-closed refusal."""
    lines = ["| " + " | ".join(HEADER) + " |", "|" + "|".join(["---"] + ["---:"] * (len(HEADER) - 1)) + "|"]
    for name, s in rows.items():
        t = s["time_ms"]
        cells = [name, s["TP"], s["TN"], s["FP"], s["FN"], _pct(s["precision"]), _pct(s["recall"]), _pct(s["f1"]),
                 _pct(s["recall_detect"]), s["tp_detected"], s["tp_fail_closed"], _pct(s["coverage"]),
                 _ms(t["mean"]), _ms(t["median"]), _ms(t["p90"]), _ms(t["max"])]
        lines.append("| " + " | ".join(str(c) for c in cells) + " |")
    return "\n".join(lines)


def model_level(items: list[tuple[str, str, Observation]]) -> list[tuple[str, Observation]]:
    """Group ``(model, label, observation)`` per model: a model is malicious if any of its files is, and flagged if
    any file is (``detected``: any flagged file was found by the tool, not refused; ``covered``: every file was)."""
    groups: dict[str, list[tuple[str, Observation]]] = {}
    for model, label, obs in items:
        groups.setdefault(model, []).append((label, obs))
    out = []
    for files in groups.values():
        label = "malicious" if any(lab == "malicious" for lab, _ in files) else "benign"
        obs = [o for _, o in files]
        out.append((label, Observation(
            positive=any(o.positive for o in obs), detected=any(o.positive and o.detected for o in obs),
            covered=all(o.covered for o in obs), ms=sum(o.ms for o in obs),
            outcome="; ".join(sorted({o.outcome for o in obs if o.outcome})))))
    return out
