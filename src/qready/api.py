"""HTTP API and web app. Code and certificate scanning stay in the CLI (local only)."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from importlib import resources
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from qready import __version__
from qready.netguard import TargetNotAllowed

app = FastAPI(title="qready", version=__version__,
              description="Pre- and post-quantum readiness API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET", "POST"],
                   allow_headers=["content-type"])

RATE_LIMIT, RATE_WINDOW = 30, 60.0
_hits: dict[str, deque[float]] = defaultdict(deque)


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.method == "POST":
        ip = request.headers.get("fly-client-ip") or (request.client.host if request.client else "?")
        now, q = time.monotonic(), _hits[ip]
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return JSONResponse({"detail": "Rate limit exceeded; try again in a minute"}, 429)
        q.append(now)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _guard(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except TargetNotAllowed as exc:
        raise HTTPException(400, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


class HostReq(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(443, ge=1, le=65535)


class TokenReq(BaseModel):
    token: str = Field(max_length=20000)
    kind: str = "access"


class IssuerReq(BaseModel):
    issuer: str = Field(max_length=500)


class SamlReq(BaseModel):
    metadata_xml: str = Field(max_length=500_000)


class AssessReq(BaseModel):
    sector: str = "other"
    organisation: str = Field("", max_length=200)
    hosts: list[str] = Field(default_factory=list, max_length=10)
    ssh_hosts: list[str] = Field(default_factory=list, max_length=5)
    oidc: list[str] = Field(default_factory=list, max_length=5)
    tokens: list[str] = Field(default_factory=list, max_length=10)
    inventory: dict[str, Any] | None = None
    inventory_yaml: str | None = Field(None, max_length=200_000)


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/api/sectors")
def api_sectors() -> dict[str, str]:
    from qready.rules import sectors
    return sectors()


@app.get("/api/controls")
def api_controls(sector: str = "bank") -> list[dict[str, Any]]:
    from qready.rules import controls_for
    return _guard(controls_for, sector)


@app.post("/api/scan/tls")
def api_tls(req: HostReq) -> dict[str, Any]:
    from qready.scanners.tls import scan_tls
    findings, res = _guard(scan_tls, req.host.strip(), req.port, timeout=6.0)
    return {"result": res.to_dict(), "findings": [f.to_dict() for f in findings]}


@app.post("/api/scan/ssh")
def api_ssh(req: HostReq) -> dict[str, Any]:
    from qready.scanners.ssh import scan_ssh
    port = 22 if req.port == 443 else req.port
    findings, res = _guard(scan_ssh, req.host.strip(), port, timeout=6.0)
    return {"result": res.to_dict(), "findings": [f.to_dict() for f in findings]}


@app.post("/api/scan/jwt")
def api_jwt(req: TokenReq) -> dict[str, Any]:
    from qready.scanners.jwt import scan_jwt
    return {"findings": [f.to_dict() for f in _guard(scan_jwt, req.token, kind=req.kind)]}


@app.post("/api/scan/oidc")
def api_oidc(req: IssuerReq) -> dict[str, Any]:
    import httpx

    from qready.scanners.idp import scan_oidc
    try:
        return {"findings": [f.to_dict() for f in _guard(scan_oidc, req.issuer.strip())]}
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"Could not fetch OIDC configuration: {exc}") from exc


@app.post("/api/scan/saml")
def api_saml(req: SamlReq) -> dict[str, Any]:
    from qready.scanners.idp import scan_saml_metadata
    return {"findings": [f.to_dict() for f in _guard(scan_saml_metadata, req.metadata_xml)]}


@app.post("/api/assess")
def api_assess(req: AssessReq, format: str = "json") -> Any:  # noqa: A002
    from qready.assess import AssessmentRequest, assess
    from qready.report import render_html
    inventory = req.inventory
    if req.inventory_yaml:
        import yaml
        try:
            inventory = yaml.safe_load(req.inventory_yaml)
        except yaml.YAMLError as exc:
            raise HTTPException(400, f"Inventory YAML: {exc}") from exc
        if not isinstance(inventory, dict):
            raise HTTPException(400, "Inventory YAML must be a mapping")
    areq = AssessmentRequest(sector=req.sector, organisation=req.organisation, hosts=req.hosts,
                             ssh_hosts=req.ssh_hosts, oidc=req.oidc, tokens=req.tokens,
                             inventory_data=inventory)
    result = _guard(assess, areq)
    if format == "html":
        result.pop("cbom", None)
        return HTMLResponse(render_html(result))
    return result


@app.get("/api/pqc/selftest")
def api_selftest() -> dict[str, Any]:
    from qready.pqc import selftest
    return selftest()


@app.get("/api/pqc/sizes")
def api_sizes() -> list[dict[str, Any]]:
    from qready.pqc import token_sizes
    return token_sizes()


@app.get("/api/samples/{name}", response_class=HTMLResponse)
def api_sample(name: str) -> str:
    if name not in ("bank", "insurer", "broker"):
        raise HTTPException(404, "Sample not found")
    return resources.files("qready.data").joinpath(f"inventory-{name}.yaml").read_text()


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return resources.files("qready.static").joinpath("index.html").read_text()
