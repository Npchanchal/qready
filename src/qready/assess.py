"""End-to-end assessment: run scanners, merge inventory, evaluate controls, prioritise, plan."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from qready import __version__
from qready.cbom import build_cbom
from qready.findings import SEVERITY_WEIGHT, Finding, Severity
from qready.inventory import Inventory, inventory_findings, load_inventory
from qready.rules import ControlResult, evaluate, grade, rulebook, scores

ROADMAP_PHASES = [
    ("now", "Now (0–6 months): fix what is exploitable today and build the inventory"),
    (2027, "By 2027: foundations (DST phase 1): inventory, ownership, plan, vendor clauses"),
    (2028, "By 2028: high-priority systems: internet TLS, SSH, PQC-capable libraries"),
    (2029, "By 2029: critical systems: authentication, tokens, PKI, payment and partner links"),
    (2033, "By 2033: everything else, then retire classical-only algorithms (NIST: 2035)"),
]


@dataclass
class AssessmentRequest:
    sector: str = "other"
    organisation: str = ""
    hosts: list[str] = field(default_factory=list)       # host[:port] for TLS
    ssh_hosts: list[str] = field(default_factory=list)   # host[:port]
    oidc: list[str] = field(default_factory=list)        # issuer URLs
    saml: list[str] = field(default_factory=list)        # metadata file paths
    tokens: list[str] = field(default_factory=list)      # JWT strings
    code: list[str] = field(default_factory=list)        # repo paths (local only)
    certs: list[str] = field(default_factory=list)       # cert file/dir paths (local only)
    inventory: str | None = None
    inventory_data: dict[str, Any] | None = None
    allow_private: bool | None = None


def _split(target: str, default_port: int) -> tuple[str, int]:
    target = target.strip().removeprefix("https://").removeprefix("ssh://").split("/")[0]
    if target.count(":") == 1:
        host, port = target.split(":")
        return host, int(port)
    return target, default_port


def run_scans(req: AssessmentRequest) -> tuple[list[Finding], set[str], list[str], dict[str, Any]]:
    from qready.scanners.cert import scan_cert_files
    from qready.scanners.code import scan_code
    from qready.scanners.deps import scan_deps
    from qready.scanners.idp import scan_oidc, scan_saml_metadata
    from qready.scanners.jwt import scan_jwt
    from qready.scanners.ssh import scan_ssh
    from qready.scanners.tls import scan_tls

    findings: list[Finding] = []
    scanned: set[str] = set()
    errors: list[str] = []
    raw: dict[str, Any] = {"tls": [], "ssh": []}

    for t in req.hosts:
        try:
            host, port = _split(t, 443)
            f, res = scan_tls(host, port, allow_private=req.allow_private)
            findings += f
            raw["tls"].append(res.to_dict())
            if not res.error:
                scanned |= {"transport", "pki"}
        except Exception as exc:  # noqa: BLE001 - one bad target must not stop the run
            errors.append(f"TLS {t}: {exc}")
    for t in req.ssh_hosts:
        try:
            host, port = _split(t, 22)
            f, res = scan_ssh(host, port, allow_private=req.allow_private)
            findings += f
            raw["ssh"].append(res.to_dict())
        except Exception as exc:  # noqa: BLE001
            errors.append(f"SSH {t}: {exc}")
    for issuer in req.oidc:
        try:
            findings += scan_oidc(issuer, allow_private=req.allow_private)
            scanned |= {"authentication", "authorisation"}
        except Exception as exc:  # noqa: BLE001
            errors.append(f"OIDC {issuer}: {exc}")
    for path in req.saml:
        try:
            findings += scan_saml_metadata(Path(path).read_text(), asset=Path(path).name)
            scanned.add("authentication")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"SAML {path}: {exc}")
    for i, tok in enumerate(req.tokens):
        try:
            findings += scan_jwt(tok, asset=f"token #{i + 1}")
            scanned.add("access-tokens")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Token #{i + 1}: {exc}")
    for path in req.code:
        try:
            findings += scan_code(path)
            findings += scan_deps(path)
            scanned |= {"code", "dependencies"}
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Code {path}: {exc}")
    for path in req.certs:
        try:
            f, _ = scan_cert_files(Path(path))
            findings += f
            scanned.add("pki")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Certs {path}: {exc}")
    return findings, scanned, errors, raw


def prioritise(findings: list[Finding], limit: int = 15) -> list[dict[str, Any]]:
    actionable = [f for f in findings if f.severity != Severity.INFO]
    actionable.sort(key=lambda f: (-SEVERITY_WEIGHT[f.severity],
                                   f.evidence.get("mosca_slack_years", 99) if f.evidence else 99,
                                   f.area, f.asset))
    seen, out = set(), []
    for f in actionable:
        key = (f.id, f.recommendation)
        if key in seen:
            continue
        seen.add(key)
        same = [g.asset for g in actionable if (g.id, g.recommendation) == key]
        out.append({"severity": str(f.severity), "area": f.area, "title": f.title,
                    "recommendation": f.recommendation, "assets": same[:10],
                    "count": len(same)})
        if len(out) >= limit:
            break
    return out


def roadmap(results: list[ControlResult]) -> list[dict[str, Any]]:
    buckets: dict[Any, list[dict[str, Any]]] = {k: [] for k, _ in ROADMAP_PHASES}
    for r in results:
        if r.result in ("pass",):
            continue
        key: Any = "now" if r.phase == "pre" and r.result in ("fail", "partial") else (r.due or 2033)
        if key not in buckets:
            key = min((k for k in buckets if k != "now" and k >= key), default=2033)
        buckets[key].append({"id": r.id, "title": r.title, "result": r.result,
                             "guidance": r.guidance})
    return [{"phase": str(k), "label": label, "items": buckets[k]} for k, label in ROADMAP_PHASES
            if buckets[k]]


def assess(req: AssessmentRequest) -> dict[str, Any]:
    inv: Inventory | None = None
    if req.inventory or req.inventory_data:
        inv = load_inventory(req.inventory, req.inventory_data)
        if req.sector == "other" and inv.sector:
            req.sector = inv.sector
        req.organisation = req.organisation or inv.organisation

    findings, scanned, errors, raw = run_scans(req)
    if inv:
        findings += inventory_findings(inv)
        scanned |= {s.area for s in inv.systems}

    results = evaluate(findings, sector=req.sector,
                       governance=inv.governance if inv else None, scanned_areas=scanned)
    sc = scores(results)
    book = rulebook()
    counts = {str(s): sum(1 for f in findings if f.severity == s) for s in Severity}
    return {
        "tool": {"name": "qready", "version": __version__},
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "organisation": req.organisation or "Unnamed organisation",
        "sector": req.sector,
        "sector_label": book["sectors"].get(req.sector, req.sector),
        "quantum_threat_year": inv.quantum_threat_year if inv else None,
        "scores": {
            "pre_quantum": {**sc["pre"], "grade": grade(sc["pre"]["score"])},
            "post_quantum": {**sc["post"], "grade": grade(sc["post"]["score"])},
            "governance": {**sc["governance"], "grade": grade(sc["governance"]["score"])},
        },
        "severity_counts": counts,
        "top_actions": prioritise(findings),
        "roadmap": roadmap(results),
        "controls": [r.to_dict() for r in results],
        "findings": [f.to_dict() for f in sorted(
            findings, key=lambda f: (-SEVERITY_WEIGHT[f.severity], f.area, f.asset))],
        "references": [{"id": r, **book["references"][r]}
                       for r in book["sector_references"].get(req.sector, [])],
        "scanned_areas": sorted(scanned),
        "errors": errors,
        "raw": raw,
        "cbom": build_cbom(findings, subject=req.organisation or "organisation"),
        "disclaimer": ("Automated assessment for planning purposes. Not legal or regulatory advice; "
                       "verify obligations against the current text of RBI, SEBI, IRDAI, CERT-In "
                       "and UIDAI publications."),
    }
