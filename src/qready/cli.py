"""qready command line."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer

from qready import __version__
from qready.findings import SEVERITY_WEIGHT, Finding, Severity

for _stream in (sys.stdout, sys.stderr):
    # Windows consoles default to a legacy code page that cannot print the status icons.
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass

app = typer.Typer(help="Pre- and post-quantum readiness scanner, CBOM and PQC migration toolkit.",
                  no_args_is_help=True, add_completion=False)
scan_app = typer.Typer(help="Run a single scanner.", no_args_is_help=True)
pqc_app = typer.Typer(help="Post-quantum toolkit: self-test, keys, experimental ML-DSA tokens.",
                      no_args_is_help=True)
app.add_typer(scan_app, name="scan")
app.add_typer(pqc_app, name="pqc")

SEV_ICON = {"critical": "✖", "high": "▲", "medium": "●", "low": "·", "info": "✓"}
JsonOpt = Annotated[bool, typer.Option("--json", help="Print JSON instead of text.")]


def _print_findings(findings: list[Finding], as_json: bool, extra: dict | None = None) -> None:
    if as_json:
        typer.echo(json.dumps({**(extra or {}), "findings": [f.to_dict() for f in findings]},
                              indent=2, default=str))
        return
    for f in sorted(findings, key=lambda f: -SEVERITY_WEIGHT[f.severity]):
        typer.echo(f"{SEV_ICON[str(f.severity)]} {str(f.severity).upper():8} {f.area:15} "
                   f"{f.title}")
        typer.echo(f"  {'':8} asset: {f.asset}   algorithm: {f.algorithm}")
        if f.severity != Severity.INFO:
            typer.echo(f"  {'':8} fix: {f.recommendation}")
    if not findings:
        typer.echo("No findings.")


def _exit_on(findings: list[Finding], fail_on: str | None) -> None:
    if fail_on:
        threshold = SEVERITY_WEIGHT[Severity(fail_on)]
        if any(SEVERITY_WEIGHT[f.severity] >= threshold and f.severity != Severity.INFO
               for f in findings):
            raise typer.Exit(2)


@app.command()
def version() -> None:
    """Show the version."""
    typer.echo(f"qready {__version__}")


# ------------------------------------------------------------------ scanners

@scan_app.command("tls")
def scan_tls_cmd(host: str, port: int = 443, as_json: JsonOpt = False,
                 legacy: bool = typer.Option(True, help="Probe TLS 1.0/1.1 acceptance.")) -> None:
    """TLS endpoint: protocol, hybrid ML-KEM key exchange, legacy versions, certificate."""
    from qready.scanners.tls import scan_tls
    findings, res = scan_tls(host, port, check_legacy=legacy)
    _print_findings(findings, as_json, {"result": res.to_dict()})


@scan_app.command("ssh")
def scan_ssh_cmd(host: str, port: int = 22, as_json: JsonOpt = False) -> None:
    """SSH server: key exchange (mlkem768x25519 / sntrup761), host keys, ciphers."""
    from qready.scanners.ssh import scan_ssh
    findings, res = scan_ssh(host, port)
    _print_findings(findings, as_json, {"result": res.to_dict()})


@scan_app.command("jwt")
def scan_jwt_cmd(token: Annotated[str, typer.Argument(help="JWT, or '-' to read stdin.")],
                 kind: str = typer.Option("access", help="access | id"),
                 as_json: JsonOpt = False) -> None:
    """Access/ID token: signing algorithm, JWE key management, expiry, PQ size impact."""
    from qready.scanners.jwt import scan_jwt
    if token == "-":
        token = sys.stdin.read().strip()
    _print_findings(scan_jwt(token, kind=kind), as_json)


@scan_app.command("oidc")
def scan_oidc_cmd(issuer: str, as_json: JsonOpt = False) -> None:
    """OpenID Connect provider: advertised algorithms and JWKS signing keys."""
    from qready.scanners.idp import scan_oidc
    _print_findings(scan_oidc(issuer), as_json)


@scan_app.command("saml")
def scan_saml_cmd(metadata: Path, as_json: JsonOpt = False) -> None:
    """SAML metadata file: signature methods and signing/encryption certificates."""
    from qready.scanners.idp import scan_saml_metadata
    _print_findings(scan_saml_metadata(metadata.read_text(), asset=metadata.name), as_json)


@scan_app.command("code")
def scan_code_cmd(path: Path = typer.Argument(Path(".")), as_json: JsonOpt = False,
                  fail_on: str | None = typer.Option(None, help="Exit 2 at/above this severity.")
                  ) -> None:
    """Source and config: crypto API calls, JWT algs, TLS configs, private keys, Indian integrations."""
    from qready.scanners.code import scan_code
    findings = scan_code(path)
    _print_findings(findings, as_json)
    _exit_on(findings, fail_on)


@scan_app.command("deps")
def scan_deps_cmd(path: Path = typer.Argument(Path(".")), as_json: JsonOpt = False) -> None:
    """Dependencies: are OpenSSL, BouncyCastle, Go, JDK and token libraries PQC-capable?"""
    from qready.scanners.deps import scan_deps
    _print_findings(scan_deps(path), as_json)


@scan_app.command("certs")
def scan_certs_cmd(path: Path, as_json: JsonOpt = False) -> None:
    """Certificate files (PEM/DER): key algorithm, size, signature, expiry."""
    from qready.scanners.cert import scan_cert_files
    findings, _ = scan_cert_files(path)
    _print_findings(findings, as_json)


# ------------------------------------------------------------------ assessment

@app.command()
def assess(
    sector: str = typer.Option("other", help="bank, coop-bank, nbfc, payments, insurer, broker, "
                               "healthcare, telecom, government, saas, other"),
    org: str = typer.Option("", help="Organisation name for the report."),
    host: list[str] = typer.Option([], "--host", "-t", help="TLS host[:port]; repeatable."),
    ssh: list[str] = typer.Option([], "--ssh", help="SSH host[:port]; repeatable."),
    oidc: list[str] = typer.Option([], "--oidc", help="OIDC issuer URL; repeatable."),
    saml: list[Path] = typer.Option([], "--saml", help="SAML metadata file; repeatable."),
    token: list[str] = typer.Option([], "--token", help="JWT to analyse; repeatable."),
    code: list[Path] = typer.Option([], "--code", help="Repository path; repeatable."),
    certs: list[Path] = typer.Option([], "--certs", help="Certificate file or dir; repeatable."),
    inventory: Path | None = typer.Option(None, "--inventory", "-i", help="Inventory YAML."),
    out: Path = typer.Option(Path("qready-report"), "--out", "-o", help="Output directory."),
    fail_on: str | None = typer.Option(None, help="Exit 2 if findings at/above this severity."),
    min_post_score: int | None = typer.Option(None, help="Exit 3 if post-quantum score is lower."),
) -> None:
    """Full assessment: scan, evaluate sector controls, score, roadmap, CBOM and reports."""
    from qready.assess import AssessmentRequest
    from qready.assess import assess as run
    from qready.report import render_html, render_markdown

    req = AssessmentRequest(sector=sector, organisation=org, hosts=host, ssh_hosts=ssh, oidc=oidc,
                            saml=[str(p) for p in saml], tokens=token, code=[str(p) for p in code],
                            certs=[str(p) for p in certs],
                            inventory=str(inventory) if inventory else None)
    result = run(req)
    out.mkdir(parents=True, exist_ok=True)
    cbom = result.pop("cbom")
    (out / "report.json").write_text(json.dumps(result, indent=2, default=str))
    (out / "report.md").write_text(render_markdown(result))
    (out / "report.html").write_text(render_html(result))
    (out / "cbom.cdx.json").write_text(json.dumps(cbom, indent=2))

    sc = result["scores"]
    for label, key in (("Pre-quantum hygiene", "pre_quantum"), ("Post-quantum readiness",
                                                                  "post_quantum"),
                       ("Governance", "governance")):
        s = sc[key]
        val = "N/A" if s["score"] is None else f"{s['score']}/100 ({s['grade']})"
        typer.echo(f"{label:24} {val:14} {s['assessed']}/{s['total']} controls assessed")
    typer.echo("Findings: " + ", ".join(f"{k} {v}" for k, v in result["severity_counts"].items()))
    for a in result["top_actions"][:5]:
        typer.echo(f"  {SEV_ICON[a['severity']]} {a['title']}")
    for err in result["errors"]:
        typer.echo(f"  ! {err}", err=True)
    typer.echo(f"Reports: {out}/report.html, report.md, report.json, cbom.cdx.json")

    if fail_on:
        threshold = SEVERITY_WEIGHT[Severity(fail_on)]
        if any(SEVERITY_WEIGHT[Severity(f["severity"])] >= threshold and f["severity"] != "info"
               for f in result["findings"]):
            raise typer.Exit(2)
    post = sc["post_quantum"]["score"]
    if min_post_score is not None and post is not None and post < min_post_score:
        raise typer.Exit(3)


@app.command()
def controls(sector: str = typer.Option("bank"), as_json: JsonOpt = False) -> None:
    """List the controls that apply to a sector."""
    from qready.rules import controls_for
    items = controls_for(sector)
    if as_json:
        typer.echo(json.dumps(items, indent=2, default=str))
        return
    for c in items:
        typer.echo(f"{c['id']:7} [{c['phase']:10}] {c['title']}")


@app.command()
def sectors() -> None:
    """List supported sectors."""
    from qready.rules import sectors as all_sectors
    for k, v in all_sectors().items():
        typer.echo(f"{k:12} {v}")


@app.command("init-inventory")
def init_inventory(sector: str = typer.Option("bank"),
                   path: Path = typer.Option(Path("qready-inventory.yaml"))) -> None:
    """Write a starter inventory YAML for systems scanners cannot reach."""
    from importlib import resources
    name = {"insurer": "insurer", "broker": "broker"}.get(sector, "bank")
    text = resources.files("qready.data").joinpath(f"inventory-{name}.yaml").read_text()
    if path.exists():
        typer.echo(f"{path} exists; not overwriting", err=True)
        raise typer.Exit(1)
    path.write_text(text.replace(f"sector: {name}", f"sector: {sector}"))
    typer.echo(f"Wrote {path}")


# ------------------------------------------------------------------ PQC toolkit

@pqc_app.command("selftest")
def pqc_selftest(as_json: JsonOpt = False) -> None:
    """Round-trip ML-KEM-768, hybrid X25519+ML-KEM and ML-DSA-65 on this machine."""
    from qready.pqc import selftest
    res = selftest()
    if as_json:
        typer.echo(json.dumps(res, indent=2))
    else:
        for k, v in res.items():
            if isinstance(v, dict):
                typer.echo(f"{'✓' if v['ok'] else '✖'} {k:24} " +
                           " ".join(f"{a}={b}" for a, b in v.items() if a != "ok"))
    if not res["all_ok"]:
        raise typer.Exit(1)


@pqc_app.command("keygen")
def pqc_keygen(out: Path = typer.Option(Path("qready-keys")),
               hybrid: bool = typer.Option(True, help="ML-DSA-65 + Ed25519 hybrid.")) -> None:
    """Generate an experimental ML-DSA-65 (optionally hybrid) token signing key."""
    from qready.pqc import keygen
    paths = keygen(out, hybrid=hybrid)
    typer.echo(f"Public JWKS: {paths['public']}\nPrivate key (0600, never commit): {paths['private']}")


@pqc_app.command("sign")
def pqc_sign(key: Path, claims: str = typer.Option('{"sub":"demo"}', help="JSON claims."),
             ttl: int = 900) -> None:
    """Sign an experimental post-quantum token."""
    from qready.pqc import sign_token
    typer.echo(sign_token(json.loads(claims), key, ttl=ttl))


@pqc_app.command("verify")
def pqc_verify(key: Path, token: str) -> None:
    """Verify an experimental post-quantum token."""
    from qready.pqc import verify_token
    try:
        typer.echo(json.dumps(verify_token(token, key), indent=2))
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"INVALID: {exc}", err=True)
        raise typer.Exit(1) from exc


@pqc_app.command("sizes")
def pqc_sizes(as_json: JsonOpt = False) -> None:
    """Compare token sizes for classical vs post-quantum signatures."""
    from qready.pqc import token_sizes
    rows = token_sizes()
    if as_json:
        typer.echo(json.dumps(rows, indent=2))
        return
    typer.echo(f"{'algorithm':30} {'pubkey':>7} {'sig':>6} {'token':>6}  cookie(4KB)  header(8KB)")
    for r in rows:
        typer.echo(f"{r['algorithm']:30} {r['public_key_bytes']:7} {r['signature_bytes']:6} "
                   f"{r['token_bytes']:6}  {'yes' if r['fits_cookie'] else 'NO':11}  "
                   f"{'yes' if r['fits_8k_header'] else 'NO'}")


# ------------------------------------------------------------------ server

@app.command()
def serve(host: str = "127.0.0.1", port: int = 8104,
          public: bool = typer.Option(False, help="Hosted mode: block private/internal targets.")
          ) -> None:
    """Start the web app and API."""
    import os

    import uvicorn
    if public:
        os.environ["QREADY_MODE"] = "api"
    uvicorn.run("qready.api:app", host=host, port=port)


if __name__ == "__main__":
    app()
