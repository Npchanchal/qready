"""Report rendering: Markdown and self-contained HTML (no external assets)."""

from __future__ import annotations

from html import escape
from typing import Any

SEV_COLOR = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#ca8a04", "low": "#2563eb",
             "info": "#6b7280"}
RESULT_COLOR = {"pass": "#15803d", "partial": "#ca8a04", "fail": "#b91c1c",
                "not-assessed": "#6b7280"}


def _score(s: dict[str, Any]) -> str:
    return "N/A" if s["score"] is None else f"{s['score']}/100 ({s['grade']})"


def render_markdown(r: dict[str, Any]) -> str:
    sc = r["scores"]
    lines = [
        f"# Quantum readiness report: {r['organisation']}",
        "",
        f"Sector: **{r['sector_label']}** · Generated {r['generated_at']} by qready "
        f"{r['tool']['version']}",
        "",
        "| Score | Value | Controls assessed |",
        "|---|---|---|",
        f"| Pre-quantum hygiene (exploitable today) | {_score(sc['pre_quantum'])} | "
        f"{sc['pre_quantum']['assessed']}/{sc['pre_quantum']['total']} |",
        f"| Post-quantum readiness | {_score(sc['post_quantum'])} | "
        f"{sc['post_quantum']['assessed']}/{sc['post_quantum']['total']} |",
        f"| Governance | {_score(sc['governance'])} | "
        f"{sc['governance']['assessed']}/{sc['governance']['total']} |",
        "",
        "Findings by severity: " + ", ".join(f"{k} {v}" for k, v in r["severity_counts"].items()),
        "",
        "## Top actions",
        "",
    ]
    for i, a in enumerate(r["top_actions"], 1):
        more = f" (+{a['count'] - 1} more)" if a["count"] > 1 else ""
        lines.append(f"{i}. **[{a['severity'].upper()}] {a['title']}**{more}: {a['recommendation']}")
    lines += ["", "## Roadmap", ""]
    for phase in r["roadmap"]:
        lines.append(f"### {phase['label']}")
        lines += [f"- {i['id']} {i['title']} ({i['result']})" for i in phase["items"]]
        lines.append("")
    lines += ["## Controls", "", "| Control | Result | Title |", "|---|---|---|"]
    lines += [f"| {c['id']} | {c['result']} | {c['title']} |" for c in r["controls"]]
    lines += ["", "## Findings", "", "| Severity | Area | Asset | Algorithm | Finding |",
              "|---|---|---|---|---|"]
    for f in r["findings"]:
        lines.append(f"| {f['severity']} | {f['area']} | {f['asset'].replace('|', '/')} | "
                     f"{f['algorithm'].replace('|', '/')} | {f['title'].replace('|', '/')} |")
    lines += ["", "## Regulatory references", ""]
    for ref in r["references"]:
        lines.append(f"- **{ref['title']}** ({ref.get('date', '')}): {ref.get('note', '')}")
    if r["errors"]:
        lines += ["", "## Scan errors", ""] + [f"- {e}" for e in r["errors"]]
    lines += ["", f"_{r['disclaimer']}_", ""]
    return "\n".join(lines)


CSS = """
body{font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#111827;background:#f8fafc}
main{max-width:1100px;margin:0 auto;padding:32px 20px}
h1{margin:0 0 4px;font-size:26px}h2{margin-top:36px;border-bottom:1px solid #e5e7eb;padding-bottom:6px}
.muted{color:#6b7280}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin:20px 0}
.card{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:16px}
.big{font-size:34px;font-weight:700}.pill{display:inline-block;padding:1px 8px;border-radius:999px;color:#fff;font-size:12px;font-weight:600}
table{width:100%;border-collapse:collapse;background:#fff;font-size:13px}th,td{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f1f5f9}details{margin:6px 0}code{font-size:12px}ol li{margin:6px 0}
"""


def render_html(r: dict[str, Any]) -> str:
    e = escape
    sc = r["scores"]

    def card(label: str, s: dict[str, Any], hint: str) -> str:
        return (f"<div class=card><div class=muted>{e(label)}</div><div class=big>"
                f"{'N/A' if s['score'] is None else s['score']}<span class=muted style='font-size:16px'>"
                f"{'' if s['score'] is None else '/100 · ' + s['grade']}</span></div>"
                f"<div class=muted>{s['assessed']}/{s['total']} controls assessed · {e(hint)}</div></div>")

    sev = "".join(f"<span class=pill style='background:{SEV_COLOR[k]}'>{e(k)} {v}</span> "
                  for k, v in r["severity_counts"].items())
    actions = "".join(
        f"<li><span class=pill style='background:{SEV_COLOR[a['severity']]}'>{e(a['severity'])}</span> "
        f"<b>{e(a['title'])}</b>{' (+' + str(a['count'] - 1) + ' more)' if a['count'] > 1 else ''}"
        f"<br>{e(a['recommendation'])}</li>" for a in r["top_actions"])
    road = "".join(
        f"<h3>{e(p['label'])}</h3><ul>" + "".join(
            f"<li><b>{e(i['id'])}</b> {e(i['title'])} "
            f"<span class=pill style='background:{RESULT_COLOR[i['result']]}'>{e(i['result'])}</span>"
            f"<br><span class=muted>{e(i['guidance'])}</span></li>" for i in p["items"]) + "</ul>"
        for p in r["roadmap"])
    controls = "".join(
        f"<tr><td>{e(c['id'])}</td><td><span class=pill style='background:{RESULT_COLOR[c['result']]}'>"
        f"{e(c['result'])}</span></td><td>{e(c['title'])}"
        + (f"<details><summary>{len(c['failing'])} failing</summary><code>"
           + "<br>".join(e(x) for x in c["failing"]) + "</code></details>" if c["failing"] else "")
        + f"</td><td class=muted>{e(', '.join(ref['id'] for ref in c['refs']))}</td></tr>"
        for c in r["controls"])
    findings = "".join(
        f"<tr><td><span class=pill style='background:{SEV_COLOR[f['severity']]}'>{e(f['severity'])}</span></td>"
        f"<td>{e(f['area'])}</td><td>{e(f['asset'])}</td><td><code>{e(f['algorithm'])}</code></td>"
        f"<td><b>{e(f['title'])}</b><br><span class=muted>{e(f['detail'])}</span><br>"
        f"→ {e(f['recommendation'])}</td></tr>" for f in r["findings"])
    refs = "".join(f"<li><b>{e(x['title'])}</b> <span class=muted>{e(str(x.get('date', '')))}</span>"
                   f"<br>{e(x.get('note', ''))}</li>" for x in r["references"])
    errors = ("<h2>Scan errors</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in r["errors"])
              + "</ul>") if r["errors"] else ""
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Quantum readiness: {e(r['organisation'])}</title><style>{CSS}</style></head><body><main>
<h1>Quantum readiness report</h1>
<div class=muted>{e(r['organisation'])} · {e(r['sector_label'])} · {e(r['generated_at'])} · qready {e(r['tool']['version'])}</div>
<div class=cards>
{card('Pre-quantum hygiene', sc['pre_quantum'], 'exploitable today')}
{card('Post-quantum readiness', sc['post_quantum'], 'harvest-now-decrypt-later and beyond')}
{card('Governance', sc['governance'], 'inventory, ownership, plan')}
</div>
<div>{sev}</div>
<h2>Top actions</h2><ol>{actions or '<li>No actionable findings.</li>'}</ol>
<h2>Roadmap</h2>{road or '<p>All assessed controls pass.</p>'}
<h2>Controls</h2><table><tr><th>ID</th><th>Result</th><th>Control</th><th>References</th></tr>{controls}</table>
<h2>Findings ({len(r['findings'])})</h2><table><tr><th>Severity</th><th>Area</th><th>Asset</th><th>Algorithm</th><th>Detail</th></tr>{findings}</table>
<h2>Regulatory references</h2><ul>{refs}</ul>{errors}
<p class=muted><i>{e(r['disclaimer'])}</i></p>
</main></body></html>"""
