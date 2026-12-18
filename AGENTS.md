# AGENTS.md: `qready` (working codename)

> Final product name is chosen at market launch. Use `qready` internally until then.

## Mission
Open-source pre- and post-quantum readiness for Indian banks, insurers, brokers, payments and
every other industry: scanners for every crypto area, sector rulebooks, CBOM, reports,
a migration toolkit, CLI/API/web app, executables and a GitHub Action.

## Authority order
1. User instructions for this session
2. This `AGENTS.md`
3. `PLAN.md`
4. Workspace `.cursor/rules/*.mdc` and `.cursor/skills/*/SKILL.md`

## Layout
| Path | What |
|---|---|
| `src/qready/algorithms.py` | Algorithm catalogue (status, primitive, NIST dates) |
| `src/qready/scanners/` | tls, ssh, jwt, idp (OIDC/SAML), cert, code, deps |
| `src/qready/inventory.py` | Manual inventory + Mosca urgency |
| `src/qready/data/controls.yaml` | Rulebook: GOV/PRE/PQ + sector controls, references |
| `src/qready/rules.py`, `assess.py` | Evaluation, scores, priorities, roadmap |
| `src/qready/cbom.py`, `report.py` | CycloneDX 1.6 CBOM, HTML/Markdown reports |
| `src/qready/pqc.py` | Self-test, experimental ML-DSA tokens, size planning |
| `src/qready/cli.py`, `api.py`, `static/` | Interfaces (port 8104) |
| `action.yml`, `.github/workflows/` | GitHub Action, CI, release binaries + GHCR, Pages |
| `site/` | GitHub Pages landing page + in-browser token analyser |
| `docs/` | Playbooks, sector guides, regulatory map, methodology |

## Commands
```bash
.venv/bin/pip install -e '.[dev]'
.venv/bin/ruff check src tests && .venv/bin/pytest -q
.venv/bin/qready serve            # http://127.0.0.1:8104
./scripts/build_binary.sh         # dist/qready
docker compose up -d --build
```

## Guardrails
- Never commit keys, tokens or customer scan output.
- Regulatory statements must be dated and marked *verify* when not confirmed.
- Hosted API keeps the SSRF guard on (`QREADY_MODE=api`); code scanning stays local.
