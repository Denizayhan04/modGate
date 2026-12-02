"""Which analyzer may be run on which detected format (``applicability.json``)."""
from __future__ import annotations

import json
from pathlib import Path

from ..formats import Format

TABLE_PATH = Path(__file__).with_name("applicability.json")


def load_table(path: Path = TABLE_PATH) -> dict[str, frozenset[str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    known = {f.value for f in Format}
    table = {}
    for name, entry in data["analyzers"].items():
        formats = frozenset(entry["formats"])
        if formats - known:
            raise ValueError(f"{name}: unknown formats in applicability table: {sorted(formats - known)}")
        table[name] = formats
    return table


def supported_formats(analyzer, table: dict[str, frozenset[str]]) -> frozenset[str]:
    """Table entry, else the analyzer's own ``formats`` attribute. Neither is an error."""
    if analyzer.name in table:
        return table[analyzer.name]
    declared = getattr(analyzer, "formats", None)
    if declared is None:
        raise ValueError(f"analyzer {analyzer.name!r} has no applicability entry (applicability.json)")
    return frozenset(declared)
