"""Loading and validating ``policy.json`` (stdlib-only; a malformed policy is an error, never a default)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path(__file__).with_name("policy.json")

MODES = ("full", "static_only")
STATIC_ONLY_CHOICES = ("REJECT", "CONVERT_ONLY")


class PolicyError(ValueError):
    pass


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

    def knows(self, source: str) -> bool:
        return source in self.critical_rejects

    def may_reject(self, source: str, kind: str) -> bool:
        kinds = self.critical_rejects.get(source, frozenset())
        return kinds == "*" or kind in kinds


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
