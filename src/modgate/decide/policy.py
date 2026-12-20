"""Loading and validating ``policy.json`` (stdlib-only; a malformed policy is an error, never a default)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("policy.json")

MODES = ("full", "static_only")
STATIC_ONLY_CHOICES = ("REJECT", "CONVERT_ONLY")


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class DetectorProfile:
    """The "detector" profile: what counts as an alarm (the rest is only reported)."""
    static_source: str                          # analyzer whose CRITICAL kinds alarm
    static_kinds: frozenset[str]
    not_alarm_globals: dict                     # module -> "*" or frozenset(names): code-object constructors
    dynamic_stage: str                          # the observe run
    dynamic_sources: frozenset[str]             # sources whose CRITICAL behaviour alarms
    observe_formats: tuple[str, ...]            # formats the observe run is applied to (all of them, not only
    #                                             the files the gate would send to dynamic analysis)
    report_columns: tuple[str, ...]
    namespace_rule: bool = False                # unlisted_core_import (stdlib/numpy) alarms too
    namespace_kind: str = "unlisted_core_import"

    @property
    def alarm_kinds(self) -> frozenset[str]:
        return self.static_kinds | ({self.namespace_kind} if self.namespace_rule else frozenset())

    def with_namespace_rule(self, on: bool) -> "DetectorProfile":
        return replace(self, namespace_rule=on)

    def is_code_object(self, module: str | None, name: str | None) -> bool:
        names = self.not_alarm_globals.get(module or "")
        return names == "*" or (names is not None and name in names)


@dataclass(frozen=True)
class Policy:
    version: str
    sha256: str                                 # of the file, recorded with every decision
    mode: str
    static_only_needs_dynamic: str
    dynamic_stage: str
    dynamic_suspicious: str
    use_observe: bool                           # observe-stage signals count only when true
    observe_stage: str
    required_analyzers: tuple[str, ...]
    require_authority_coverage: str | None
    critical_rejects: dict                      # source name -> "*" or frozenset of kinds
    detector: DetectorProfile | None = None

    def knows(self, source: str) -> bool:
        return source in self.critical_rejects

    def may_reject(self, source: str, kind: str) -> bool:
        kinds = self.critical_rejects.get(source, frozenset())
        return kinds == "*" or kind in kinds


def _detector(d: dict) -> DetectorProfile:
    s, dyn = d["static_alarm"], d["dynamic_alarm"]
    skip = {m: "*" if v == "*" else frozenset(v) for m, v in s["not_alarms_globals"].items()}
    profile = DetectorProfile(
        static_source=str(s["source"]), static_kinds=frozenset(s["kinds"]), not_alarm_globals=skip,
        dynamic_stage=str(dyn["stage"]), dynamic_sources=frozenset(dyn["sources"]),
        observe_formats=tuple(d["observe_formats"]), report_columns=tuple(d["report_columns"]),
        namespace_rule=bool(d["namespace_rule"]))
    if not profile.static_kinds or not profile.dynamic_sources or not profile.observe_formats:
        raise PolicyError("detector profile: static kinds, dynamic sources and observe formats must not be empty")
    return profile


def load_policy(path: Path = DEFAULT_PATH, *, mode: str | None = None,
                static_only_needs_dynamic: str | None = None, use_observe: bool | None = None) -> Policy:
    """``mode`` / ``static_only_needs_dynamic`` / ``use_observe`` override the file (benchmark ablation)."""
    raw = Path(path).read_bytes()
    try:
        d = json.loads(raw)
        policy = Policy(
            version=str(d["version"]),
            sha256=hashlib.sha256(raw).hexdigest(),
            mode=mode or d["mode"],
            static_only_needs_dynamic=static_only_needs_dynamic or d["static_only_needs_dynamic"],
            dynamic_stage=d["dynamic_stage"],
            dynamic_suspicious=d["dynamic_suspicious"],
            use_observe=d["use_observe"] if use_observe is None else use_observe,
            observe_stage=d["observe_stage"],
            required_analyzers=tuple(d["required_analyzers"]),
            require_authority_coverage=d["require_authority_coverage"],
            critical_rejects={
                name: "*" if s["critical_rejects"] == "*" else frozenset(s["critical_rejects"])
                for name, s in d["sources"].items()
            },
            detector=_detector(d["detector"]) if "detector" in d else None,
        )
    except (json.JSONDecodeError, KeyError, TypeError, AttributeError) as e:
        raise PolicyError(f"invalid policy {path}: {type(e).__name__}: {e}") from e
    if policy.mode not in MODES:
        raise PolicyError(f"unknown mode: {policy.mode!r}")
    if policy.static_only_needs_dynamic not in STATIC_ONLY_CHOICES:
        raise PolicyError(f"static_only_needs_dynamic must be one of {STATIC_ONLY_CHOICES}")
    if not isinstance(policy.use_observe, bool):
        raise PolicyError("use_observe must be true or false")
    if policy.dynamic_suspicious not in STATIC_ONLY_CHOICES:
        raise PolicyError(f"dynamic_suspicious must be one of {STATIC_ONLY_CHOICES}")
    return policy
