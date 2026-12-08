"""Output formatters: Terminal, JSON, SARIF 2.1.0, and Dual-Lens HTML reports."""

from __future__ import annotations

import html
import json
from typing import Any

from .scanners import PILLAR_LABELS, ScanReport

_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}


def render_terminal(report: ScanReport) -> str:
    """Render a crisp terminal summary of scan results."""
    counts = report.severity_counts
    lines = [
        f"ies-baseline | target={report.target}",
        f"Files scanned: {report.scanned_files} | Host checks: {'on' if report.host_checked else 'off'} | Score: {report.risk_score}/100",
        (
            f"Findings: {len(report.findings)} "
            f"(critical={counts['critical']}, high={counts['high']}, "
            f"medium={counts['medium']}, low={counts['low']})"
        ),
        "-" * 72,
    ]
    if not report.findings:
        lines.append("PASS: No baseline findings detected.")
        return "\n".join(lines)

    for item in report.findings:
        lines.append(
            f"[{item.severity.upper():8}] {item.rule_id} {item.file_path}:{item.line} - {item.title}"
        )
        lines.append(f"           Fix: {item.remediation}")
    return "\n".join(lines)


def render_json(report: ScanReport) -> str:
    """Render structured JSON output."""
    return json.dumps(report.to_dict(), indent=2)


def render_sarif(report: ScanReport) -> str:
    """Render GitHub Code Scanning compatible SARIF 2.1.0 JSON."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        if finding.rule_id not in rules_map:
            rules_map[finding.rule_id] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation},
                "properties": {
                    "pillar": finding.pillar,
                    "severity": finding.severity,
                },
            }
        uri = finding.file_path.replace("\\", "/")
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": f"{finding.title}: {finding.description} Remediation: {finding.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ies-baseline",
                        "organization": "Inception Engine Systems",
                        "version": "0.1.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render_html(report: ScanReport) -> str:
    """Render a standalone Dual-Lens HTML report (Founder Risk Summary + Engineer Checklist)."""
    counts = report.severity_counts
    p_counts = report.pillar_counts
    score = report.risk_score
    badge_color = "#0D9488" if score >= 85 else ("#D97706" if score >= 60 else "#DC2626")

    pillar_cards = []
    for key, label in PILLAR_LABELS.items():
        cnt = p_counts.get(key, 0)
        status_cls = "ok" if cnt == 0 else "warn"
        pillar_cards.append(
            f'<div class="pillar-card {status_cls}">'
            f'<div class="pillar-name">{html.escape(label)}</div>'
            f'<div class="pillar-count">{cnt} finding{"s" if cnt != 1 else ""}</div>'
            f"</div>"
        )

    founder_rows = []
    engineer_rows = []
    for idx, f in enumerate(report.findings, start=1):
        sev_esc = html.escape(f.severity)
        founder_rows.append(
            f'<div class="card-row sev-{sev_esc}">'
            f'<div class="row-head"><span class="pill {sev_esc}">{sev_esc.upper()}</span>'
            f'<strong>{html.escape(f.title)}</strong></div>'
            f'<p class="impact">{html.escape(f.founder_impact)}</p>'
            f'<p class="meta">Area: {html.escape(PILLAR_LABELS.get(f.pillar, f.pillar))} | Location: <code>{html.escape(f.file_path)}</code></p>'
            f"</div>"
        )
        engineer_rows.append(
            f'<label class="check-row sev-{sev_esc}">'
            f'<input type="checkbox" data-id="{idx}">'
            f'<div class="check-body">'
            f'<div class="row-head"><span class="pill {sev_esc}">{sev_esc.upper()}</span>'
            f'<code>{html.escape(f.rule_id)}</code> '
            f'<strong>{html.escape(f.file_path)}:{f.line}</strong></div>'
            f'<div class="desc">{html.escape(f.description)}</div>'
            f'<div class="fix">Fix: {html.escape(f.remediation)}</div>'
            f"</div></label>"
        )

    empty_msg = '<div class="empty-ok">All 5 security pillars passed with zero baseline findings.</div>'
    founder_html = "".join(founder_rows) if founder_rows else empty_msg
    engineer_html = "".join(engineer_rows) if engineer_rows else empty_msg

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IES Baseline Security Report</title>
<style>
  :root {{
    --bg: #F8FAFC;
    --surface: #FFFFFF;
    --ink: #0F172A;
    --muted: #475569;
    --border: #E2E8F0;
    --accent: #0D9488;
    --crit: #B91C1C;
    --high: #DC2626;
    --med: #D97706;
    --low: #2563EB;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    background: var(--bg);
    color: var(--ink);
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; padding: 28px 20px 48px; }}
  .header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border);
  }}
  .brand {{ font-size: 12px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent); }}
  h1 {{ margin: 4px 0 4px; font-size: 26px; font-weight: 700; }}
  .sub {{ color: var(--muted); font-size: 14px; }}
  .score-box {{
    background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
    padding: 14px 22px; text-align: right; min-width: 170px;
  }}
  .score-val {{ font-size: 32px; font-weight: 800; color: {badge_color}; line-height: 1.1; }}
  .score-lbl {{ font-size: 12px; color: var(--muted); }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 20px 0; align-items: center; }}
  .tab-btn {{
    border: 1px solid var(--border); background: var(--surface); color: var(--ink);
    padding: 8px 14px; border-radius: 999px; font-size: 13px; font-weight: 600; cursor: pointer;
  }}
  .tab-btn.active {{ background: var(--ink); color: #FFFFFF; border-color: var(--ink); }}
  .pillars {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 22px; }}
  .pillar-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }}
  .pillar-card.warn {{ border-left: 4px solid var(--med); }}
  .pillar-card.ok {{ border-left: 4px solid var(--accent); }}
  .pillar-name {{ font-size: 13px; font-weight: 600; }}
  .pillar-count {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
  .dual-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
  .dual-grid.single {{ grid-template-columns: 1fr; }}
  @media (max-width: 900px) {{ .dual-grid {{ grid-template-columns: 1fr; }} }}
  .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 20px; }}
  .panel h2 {{ margin: 0 0 6px; font-size: 18px; }}
  .panel-sub {{ margin: 0 0 16px; color: var(--muted); font-size: 13px; }}
  .card-row, .check-row {{
    display: block; border: 1px solid var(--border); border-radius: 10px;
    padding: 12px 14px; margin-bottom: 10px; background: #FCFDFF;
  }}
  .check-row {{ display: flex; gap: 10px; align-items: flex-start; cursor: pointer; }}
  .check-row input {{ margin-top: 4px; }}
  .row-head {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 6px; }}
  .pill {{
    font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; color: #FFFFFF;
  }}
  .pill.critical {{ background: var(--crit); }}
  .pill.high {{ background: var(--high); }}
  .pill.medium {{ background: var(--med); }}
  .pill.low {{ background: var(--low); }}
  .impact, .desc {{ margin: 4px 0; font-size: 14px; }}
  .fix {{ font-size: 13px; color: var(--accent); font-weight: 500; margin-top: 4px; }}
  .meta {{ margin: 4px 0 0; font-size: 12px; color: var(--muted); }}
  .empty-ok {{ padding: 18px; border-radius: 10px; background: #ECFDF5; color: #065F46; font-weight: 600; }}
  .hidden {{ display: none; }}
</style>
</head>
<body>
<div class="wrap">
  <header class="header">
    <div>
      <div class="brand">Inception Engine Systems | ies-baseline</div>
      <h1>Dual-Lens Security Baseline Report</h1>
      <div class="sub">Target: <code>{html.escape(report.target)}</code> | Files: {report.scanned_files} | Critical: {counts['critical']} | High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']}</div>
    </div>
    <div class="score-box">
      <div class="score-val">{score}/100</div>
      <div class="score-lbl">Offline Posture Score</div>
    </div>
  </header>

  <div class="controls">
    <button class="tab-btn active" onclick="setLens('both', this)">Side-by-Side Dual Lens</button>
    <button class="tab-btn" onclick="setLens('founder', this)">Founder Executive Summary</button>
    <button class="tab-btn" onclick="setLens('engineer', this)">Engineer Remediation Checklist</button>
  </div>

  <section class="pillars">{''.join(pillar_cards)}</section>

  <main id="grid" class="dual-grid">
    <section id="panel-founder" class="panel">
      <h2>Founder &amp; Executive Risk Summary</h2>
      <p class="panel-sub">Plain-English business risk posture and exposure priorities.</p>
      {founder_html}
    </section>
    <section id="panel-engineer" class="panel">
      <h2>Engineer Remediation Checklist</h2>
      <p class="panel-sub">File, line number, rule ID, and actionable patch instructions.</p>
      {engineer_html}
    </section>
  </main>
</div>
<script>
function setLens(mode, btn) {{
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  const grid = document.getElementById('grid');
  const f = document.getElementById('panel-founder');
  const e = document.getElementById('panel-engineer');
  if (mode === 'both') {{
    grid.classList.remove('single');
    f.classList.remove('hidden');
    e.classList.remove('hidden');
  }} else if (mode === 'founder') {{
    grid.classList.add('single');
    f.classList.remove('hidden');
    e.classList.add('hidden');
  }} else {{
    grid.classList.add('single');
    f.classList.add('hidden');
    e.classList.remove('hidden');
  }}
}}
</script>
</body>
</html>
"""
