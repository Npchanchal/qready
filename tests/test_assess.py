import json
from importlib import resources

import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from qready.api import app as api
from qready.assess import AssessmentRequest, assess
from qready.cbom import build_cbom
from qready.cli import app as cli
from qready.inventory import inventory_findings, load_inventory
from qready.pqc import keygen, selftest, sign_token, token_sizes, verify_token
from qready.report import render_html, render_markdown
from qready.rules import controls_for, rulebook


def sample(name):
    return yaml.safe_load(resources.files("qready.data").joinpath(f"inventory-{name}.yaml").read_text())


def test_rulebook_integrity():
    book = rulebook()
    ids = [c["id"] for c in book["controls"]]
    assert len(ids) == len(set(ids))
    for c in book["controls"]:
        for r in c.get("refs", []):
            assert r in book["references"], (c["id"], r)
    for sector in book["sectors"]:
        assert controls_for(sector)
        assert sector in book["sector_references"]
    assert any(c["id"] == "BNK-01" for c in controls_for("bank"))
    assert not any(c["id"] == "BNK-01" for c in controls_for("insurer"))


def test_inventory_mosca():
    inv = load_inventory(data=sample("bank"))
    fs = inventory_findings(inv)
    edge = next(f for f in fs if f.asset.startswith("Internet & mobile"))
    assert edge.id == "INV-transport-HNDL" and edge.severity == "high"
    hsm = next(f for f in fs if f.asset.startswith("Card issuance"))
    assert hsm.status == "classical-weak"


def test_assess_offline(vuln_repo):
    req = AssessmentRequest(sector="bank", code=[str(vuln_repo)], certs=[str(vuln_repo / "certs")],
                            inventory_data=sample("bank"))
    r = assess(req)
    assert r["scores"]["pre_quantum"]["score"] is not None
    assert r["scores"]["post_quantum"]["score"] < 60
    assert r["scores"]["governance"]["score"] is not None
    res = {c["id"]: c["result"] for c in r["controls"]}
    assert res["PRE-05"] == "fail"
    assert res["BNK-01"] == "fail"
    assert res["GOV-02"] == "pass"
    assert r["roadmap"][0]["phase"] == "now"
    assert r["cbom"]["specVersion"] == "1.6" and r["cbom"]["components"]
    assert "Quantum readiness" in render_html(r) and "## Top actions" in render_markdown(r)


def test_broker_hybrid_passes_pq01_via_inventory():
    r = assess(AssessmentRequest(inventory_data=sample("broker")))
    assert r["sector"] == "broker"
    assert any(f["id"] == "INV-transport-OK" for f in r["findings"])


def test_cbom_levels():
    from qready.findings import Finding, Severity
    f = Finding("X", "transport", "a", "X25519MLKEM768", "hybrid", Severity.INFO, "t", "d", "r")
    comp = build_cbom([f])["components"][0]
    assert comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3


def test_pqc_tokens(tmp_path):
    assert selftest()["all_ok"]
    for hybrid in (True, False):
        paths = keygen(tmp_path / str(hybrid), hybrid=hybrid)
        tok = sign_token({"sub": "cust-1"}, paths["private"])
        assert verify_token(tok, paths["public"])["sub"] == "cust-1"
        tampered = tok[:-8] + ("A" * 8 if not tok.endswith("A" * 8) else "B" * 8)
        try:
            verify_token(tampered, paths["public"])
            raise AssertionError("tampered token verified")
        except AssertionError:
            raise
        except Exception:  # noqa: BLE001
            pass
        assert (paths["private"].stat().st_mode & 0o777) == 0o600
    rows = {r["algorithm"]: r for r in token_sizes()}
    assert rows["ES256 (P-256)"]["fits_cookie"] and not rows["ML-DSA-65"]["fits_cookie"]


def test_cli(vuln_repo, tmp_path):
    runner = CliRunner()
    assert runner.invoke(cli, ["version"]).exit_code == 0
    assert "BNK-01" in runner.invoke(cli, ["controls", "--sector", "bank"]).output
    res = runner.invoke(cli, ["scan", "code", str(vuln_repo), "--fail-on", "critical"])
    assert res.exit_code == 2
    out = tmp_path / "rep"
    res = runner.invoke(cli, ["assess", "--sector", "bank", "--code", str(vuln_repo), "-o", str(out)])
    assert res.exit_code == 0, res.output
    assert json.loads((out / "cbom.cdx.json").read_text())["bomFormat"] == "CycloneDX"
    assert (out / "report.html").exists()


def test_api(monkeypatch):
    monkeypatch.setenv("QREADY_MODE", "api")
    c = TestClient(api)
    assert c.get("/healthz").json()["status"] == "ok"
    assert "bank" in c.get("/api/sectors").json()
    assert c.get("/").status_code == 200
    assert c.post("/api/scan/tls", json={"host": "127.0.0.1"}).status_code == 400
    assert c.post("/api/scan/tls", json={"host": "169.254.169.254"}).status_code == 400
    r = c.post("/api/assess", json={"sector": "insurer", "inventory_yaml": c.get("/api/samples/insurer").text})
    assert r.status_code == 200 and r.json()["sector"] == "insurer"
    assert c.get("/api/pqc/selftest").json()["all_ok"]
