"""Evaluates the rulebook (data/controls.yaml) against findings and governance answers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from qready.algorithms import Status
from qready.findings import Finding, Severity

GOOD = {Status.QUANTUM_SAFE, Status.HYBRID}
PHASES = ("pre", "post", "governance")


@lru_cache(maxsize=1)
def rulebook() -> dict[str, Any]:
    text = resources.files("qready.data").joinpath("controls.yaml").read_text()
    return yaml.safe_load(text)


def sectors() -> dict[str, str]:
    return rulebook()["sectors"]


def controls_for(sector: str) -> list[dict[str, Any]]:
    if sector not in sectors():
        raise ValueError(f"Unknown sector '{sector}'. Choose from: {', '.join(sectors())}")
    return [c for c in rulebook()["controls"] if not c.get("sectors") or sector in c["sectors"]]


@dataclass
class ControlResult:
    id: str
    phase: str
    title: str
    result: str  # pass | partial | fail | not-assessed
    weight: int
    due: int | None
    guidance: str
    refs: list[dict[str, Any]]
    failing: list[str] = field(default_factory=list)
    passing: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


def _matches(f: Finding, patterns: list[str], control: dict[str, Any] | None = None) -> bool:
    if control and control.get("asset_match") and not re.search(control["asset_match"], f.asset, re.I):
        return False
    return any(fnmatchcase(f.id, p) for p in patterns)


def _is_fail(f: Finding, control: dict[str, Any]) -> bool:
    if not _matches(f, control.get("fail", []), control):
        return False
    if "fail_status" in control:
        ok = str(f.status) in control["fail_status"]
    else:
        ok = f.status not in GOOD and f.severity != Severity.INFO
    if ok and control.get("fail_algorithm"):
        ok = bool(re.search(control["fail_algorithm"], f.algorithm, re.I))
    return ok


def evaluate(findings: list[Finding], *, sector: str = "other",
             governance: dict[str, bool] | None = None,
             scanned_areas: set[str] | None = None) -> list[ControlResult]:
    governance = governance or {}
    scanned_areas = scanned_areas or set()
    refs = rulebook()["references"]
    results = []
    for c in controls_for(sector):
        failing = [f"{f.asset}: {f.title}" for f in findings if _is_fail(f, c)]
        passing = [f"{f.asset}: {f.title}" for f in findings
                   if _matches(f, c.get("pass", []), c) and not _is_fail(f, c)]
        if c["phase"] == "governance":
            ans = governance.get(c["answer"])
            result = "not-assessed" if ans is None else ("pass" if ans else "fail")
        elif failing and passing:
            result = "partial"
        elif failing:
            result = "fail"
        elif passing or (set(c.get("areas", [])) & scanned_areas and not c.get("pass")):
            result = "pass"
        else:
            result = "not-assessed"
        results.append(ControlResult(
            id=c["id"], phase=c["phase"], title=c["title"], result=result,
            weight=int(c.get("weight", 1)), due=c.get("due"), guidance=c.get("guidance", ""),
            refs=[{"id": r, **refs.get(r, {})} for r in c.get("refs", [])],
            failing=sorted(set(failing))[:20], passing=sorted(set(passing))[:20],
        ))
    return results


def scores(results: list[ControlResult]) -> dict[str, dict[str, float | int | None]]:
    out: dict[str, dict[str, float | int | None]] = {}
    for phase in PHASES:
        rs = [r for r in results if r.phase == phase]
        assessed = [r for r in rs if r.result != "not-assessed"]
        total = sum(r.weight for r in assessed)
        got = sum(r.weight * {"pass": 1.0, "partial": 0.5}.get(r.result, 0.0) for r in assessed)
        out[phase] = {
            "score": round(100 * got / total) if total else None,
            "assessed": len(assessed), "total": len(rs),
            "coverage": round(100 * len(assessed) / len(rs)) if rs else 0,
        }
    return out


def grade(score: float | None) -> str:
    if score is None:
        return "N/A"
    for limit, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= limit:
            return g
    return "E"
