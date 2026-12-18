"""Manual crypto inventory (YAML) for systems scanners cannot reach: core banking, HSMs, payment
switches, VPNs, partner links, backups. Adds Mosca's-theorem urgency to each system.

Mosca: if (data shelf life + migration time) > (years until a cryptographically relevant
quantum computer), data protected today is already at risk.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from qready.algorithms import Primitive, Status, classify, worst
from qready.findings import AREAS, Finding, Severity

DEFAULT_THREAT_YEAR = 2032  # planning assumption, not a prediction; override per organisation
EXPOSURES = ("internet", "partner", "internal")


@dataclass
class System:
    name: str
    area: str
    algorithms: list[str]
    data_shelf_life_years: float = 5
    migration_time_years: float = 2
    exposure: str = "internal"
    vendor: str = ""
    owner: str = ""
    vendor_pqc_roadmap: bool | None = None
    notes: str = ""

    def mosca_slack(self, threat_year: int, today: date | None = None) -> float:
        year = (today or date.today()).year
        return threat_year - (year + self.data_shelf_life_years + self.migration_time_years)


@dataclass
class Inventory:
    organisation: str = ""
    sector: str = "other"
    quantum_threat_year: int = DEFAULT_THREAT_YEAR
    governance: dict[str, bool] = field(default_factory=dict)
    systems: list[System] = field(default_factory=list)


def load_inventory(path: str | Path | None = None, data: dict[str, Any] | None = None) -> Inventory:
    if data is None:
        data = yaml.safe_load(Path(path).read_text()) if path else {}
    data = data or {}
    systems = []
    for i, s in enumerate(data.get("systems") or []):
        area = s.get("area", "governance")
        if area not in AREAS:
            raise ValueError(f"systems[{i}].area '{area}' not one of {', '.join(AREAS)}")
        exposure = s.get("exposure", "internal")
        if exposure not in EXPOSURES:
            raise ValueError(f"systems[{i}].exposure must be one of {', '.join(EXPOSURES)}")
        algs = s.get("algorithms") or []
        if isinstance(algs, str):
            algs = [a.strip() for a in algs.split(",")]
        systems.append(System(
            name=s["name"], area=area, algorithms=algs,
            data_shelf_life_years=float(s.get("data_shelf_life_years", 5)),
            migration_time_years=float(s.get("migration_time_years", 2)),
            exposure=exposure, vendor=s.get("vendor", ""), owner=s.get("owner", ""),
            vendor_pqc_roadmap=s.get("vendor_pqc_roadmap"), notes=s.get("notes", ""),
        ))
    return Inventory(
        organisation=data.get("organisation", ""),
        sector=data.get("sector", "other"),
        quantum_threat_year=int(data.get("quantum_threat_year", DEFAULT_THREAT_YEAR)),
        governance={k: bool(v) for k, v in (data.get("governance") or {}).items()},
        systems=systems,
    )


def inventory_findings(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for s in inv.systems:
        classes = [classify(a) for a in s.algorithms] or [classify("")]
        status = worst([c.status for c in classes])
        slack = s.mosca_slack(inv.quantum_threat_year)
        exposed = s.exposure in ("internet", "partner")
        confidentiality = any(c.primitive in (Primitive.KEY_EXCHANGE, Primitive.KEM, Primitive.PKE)
                              for c in classes if c.status == Status.QUANTUM_VULNERABLE)
        evidence = {"algorithms": s.algorithms, "exposure": s.exposure, "vendor": s.vendor,
                    "owner": s.owner, "shelf_life": s.data_shelf_life_years,
                    "migration_years": s.migration_time_years, "mosca_slack_years": slack,
                    "vendor_pqc_roadmap": s.vendor_pqc_roadmap}

        if status in (Status.QUANTUM_SAFE, Status.HYBRID) or (
                s.area == "third-party" and s.vendor_pqc_roadmap):
            out.append(Finding(
                id=f"INV-{s.area}-OK", area=s.area, asset=s.name,
                algorithm=", ".join(s.algorithms), status=status if status != Status.UNKNOWN
                else Status.HYBRID, severity=Severity.INFO, source="inventory",
                title=f"{s.name}: ready" if status in (Status.QUANTUM_SAFE, Status.HYBRID)
                else f"{s.name}: counterparty PQC roadmap on file",
                detail=s.notes or "Recorded in inventory", recommendation="Keep under review",
                evidence=evidence,
            ))
            continue
        if status == Status.CLASSICAL_WEAK:
            sev, suffix = (Severity.CRITICAL if exposed else Severity.HIGH), "WEAK"
            title = f"{s.name}: classically weak crypto ({', '.join(s.algorithms)})"
        elif status == Status.QUANTUM_VULNERABLE:
            hndl = confidentiality and (exposed or s.data_shelf_life_years >= 5)
            if slack < 0:
                sev = Severity.HIGH if (hndl or exposed) else Severity.MEDIUM
                urgency = f"Mosca: {abs(slack):.0f} years overdue"
            elif slack < 2:
                sev, urgency = Severity.MEDIUM, f"Mosca: {slack:.0f} years of slack"
            else:
                sev, urgency = Severity.LOW, f"Mosca: {slack:.0f} years of slack"
            suffix = "HNDL" if hndl else "QV"
            title = f"{s.name}: quantum-vulnerable ({urgency})"
        else:
            sev, suffix = Severity.LOW, "UNKNOWN"
            title = f"{s.name}: algorithms not recorded"
        rec = "; ".join(dict.fromkeys(c.replacement for c in classes if c.replacement not in ("—", "")))
        if s.area == "third-party" and not s.vendor_pqc_roadmap:
            rec = f"Obtain {s.vendor or 'counterparty'} PQC roadmap and test dates. {rec}"
        out.append(Finding(
            id=f"INV-{s.area}-{suffix}", area=s.area, asset=s.name,
            algorithm=", ".join(s.algorithms) or "-", status=status, severity=sev,
            source="inventory", title=title,
            detail=(f"Shelf life {s.data_shelf_life_years:g}y + migration "
                    f"{s.migration_time_years:g}y vs threat year {inv.quantum_threat_year}. "
                    f"{s.notes}").strip(),
            recommendation=rec or "Review", evidence=evidence,
        ))
    return out
