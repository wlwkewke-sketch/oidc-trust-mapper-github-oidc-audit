"""Human, JSON and self-contained HTML reporting."""

from __future__ import annotations

import html
import json

from oidc_trust_mapper import __version__
from oidc_trust_mapper.checks import DETECTIONS, LIMITS
from oidc_trust_mapper.model import ReportData

_ANSI = {
    "CRITICAL": "\033[1;31m",
    "HIGH": "\033[31m",
    "MEDIUM": "\033[33m",
    "LOW": "\033[36m",
    "INFO": "\033[90m",
}
_RESET = "\033[0m"


def _sev(severity: str, use_color: bool) -> str:
    label = f"[{severity}]"
    if use_color:
        return f"{_ANSI.get(severity, '')}{label}{_RESET}"
    return label


def _indent(text: str, prefix: str = "    ") -> str:
    return "\n".join(prefix + line if line else line for line in text.splitlines())


def _score_line(report) -> str:
    parts = " + ".join(f"{label} ({points})" for label, points in report.score_components)
    total = sum(points for _, points in report.score_components)
    if total > report.score:
        return f"{parts} = {report.score}/100 (capped at 100; components sum to {total})"
    return f"{parts} = {report.score}/100"


def format_human(report: ReportData, use_color: bool = False) -> str:
    lines: list[str] = []
    verdict = report.verdict_line()
    if use_color and report.attention:
        worst = report.attention[0].severity
        verdict = f"{_ANSI.get(worst, '')}{verdict}{_RESET}"
    lines.append(verdict)
    lines.append("")

    lines.append("Detected inputs:")
    for item in report.inputs:
        lines.append(f"  {item.path}: {item.detected}")
    cloud_counts: dict[str, int] = {}
    for item in report.roles:
        cloud_counts[item.role.cloud] = cloud_counts.get(item.role.cloud, 0) + 1
    cloud_text = ", ".join(
        f"{count} {cloud.upper()}" for cloud, count in sorted(cloud_counts.items())
    )
    lines.append(
        f"Roles mapped: {len(report.roles)}"
        + (f" ({cloud_text})" if cloud_text else "")
        + f"   Workflows scanned: {report.workflow_files}"
        + f" ({len(report.workflows)} OIDC login use(s))"
    )
    lines.append("")

    lines.append("== Role map (who can assume what) ==")
    if not report.roles:
        lines.append("  No GitHub OIDC trust roles found in the inputs.")
    for item in sorted(report.roles, key=lambda r: (-r.score, r.role.name)):
        role = item.role
        lines.append(f"[{item.score}/100] {role.cloud.upper()} {role.name}  ({role.identifier})")
        lines.append(f"  Source: {role.source}")
        lines.append(f"  Can be assumed by: {item.who_can_match}")
        if role.subjects:
            lines.append(f"  Subject(s): {', '.join(role.subjects)}")
        elif role.cloud == "gcp":
            lines.append("  Subject(s): (derived from attributeCondition; see evidence)")
        if role.audiences:
            lines.append(f"  Audience(s): {', '.join(role.audiences)}")
        else:
            lines.append("  Audience(s): (none in export)")
        lines.append(f"  Score: {_score_line(item)}")
        if role.privileged_reasons:
            lines.append("  Privileged because: " + "; ".join(role.privileged_reasons))
        if role.used_by:
            lines.append("  Used by: " + ", ".join(role.used_by))
        else:
            lines.append("  Used by: (no scanned workflow references it)")
    lines.append("")

    lines.append("== Findings (ranked by severity) ==")
    actionable = [f for f in report.findings if f.severity != "INFO"]
    infos = [f for f in report.findings if f.severity == "INFO"]
    if not actionable:
        lines.append("  None.")
    for finding in actionable:
        lines.append(
            f"{_sev(finding.severity, use_color)} {finding.code} - "
            f"{finding.cloud} {finding.role_name}"
        )
        lines.append(f"  What: {finding.what}")
        lines.append(f"  Why: {finding.why}")
        lines.append("  Evidence:")
        for ev in finding.evidence:
            lines.append(f"    - {ev}")
        lines.append(f"  Next step: {finding.next_step}")
        if finding.fix:
            lines.append("  Fixed starting point:")
            lines.append(_indent(finding.fix, "    "))
        lines.append("")
    if infos:
        lines.append("== Informational notes ==")
        for finding in infos:
            lines.append(f"[INFO] {finding.code} - {finding.cloud} {finding.role_name}")
            lines.append(f"  What: {finding.what}")
            lines.append(f"  Why: {finding.why}")
            for ev in finding.evidence:
                lines.append(f"    - {ev}")
            lines.append(f"  Next step: {finding.next_step}")
        lines.append("")

    lines.append("== Detection starting point (adapt to your SIEM) ==")
    lines.append(_indent(DETECTIONS["splunk"], "  "))
    lines.append(_indent(DETECTIONS["note"], "  "))
    lines.append("")
    lines.append("Limits:")
    for limit in LIMITS:
        lines.append(f"  - {limit}")
    return "\n".join(lines).rstrip() + "\n"


def payload(report: ReportData) -> dict:
    return {
        "tool": "oidc-trust-mapper",
        "version": __version__,
        "verdict": report.verdict_line(),
        "counts": report.counts,
        "attention": len(report.attention),
        "inputs": [{"path": item.path, "detected": item.detected} for item in report.inputs],
        "roles": [
            {
                "cloud": item.role.cloud,
                "name": item.role.name,
                "identifier": item.role.identifier,
                "source": item.role.source,
                "subjects": item.role.subjects,
                "audiences": item.role.audiences,
                "scope": item.scope_kind,
                "who_can_match": item.who_can_match,
                "score": item.score,
                "score_components": [
                    {"label": label, "points": points} for label, points in item.score_components
                ],
                "privileged": item.role.privileged,
                "privileged_reasons": item.role.privileged_reasons,
                "used_by": item.role.used_by,
                "evidence": item.role.evidence,
            }
            for item in report.roles
        ],
        "workflows": [
            {
                "path": use.path,
                "kind": use.kind,
                "action": use.action,
                "role_ref": use.role_ref,
                "line": use.line_no,
                "id_token_write": use.id_token_write,
                "write_all": use.write_all,
                "environments": use.environments,
            }
            for use in report.workflows
        ],
        "workflow_files": report.workflow_files,
        "findings": [
            {
                "code": finding.code,
                "severity": finding.severity,
                "cloud": finding.cloud,
                "role": finding.role_name,
                "what": finding.what,
                "why": finding.why,
                "evidence": finding.evidence,
                "next_step": finding.next_step,
                "fix": finding.fix,
            }
            for finding in report.findings
        ],
        "detections": DETECTIONS,
        "limits": LIMITS,
    }


def format_json(report: ReportData) -> str:
    # ASCII-escaped so non-ASCII evidence survives any console encoding;
    # JSON parsers decode the escapes back to the same strings.
    return json.dumps(payload(report), indent=2, ensure_ascii=True)


_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;
padding:0 1rem;color:#17202a;background:#fff;max-width:1100px}
h1{font-size:1.5rem} h2{margin-top:2rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem}
th,td{border:1px solid #cfd8dc;padding:.45rem .6rem;text-align:left;
vertical-align:top}
th{background:#eceff1;cursor:pointer;user-select:none} th:hover{background:#dde3e6}
pre{background:#f6f8fa;border:1px solid #dfe4e8;padding:.7rem;overflow-x:auto;
white-space:pre-wrap}
code{font-family:ui-monospace,Consolas,monospace;font-size:.85em}
.badge{display:inline-block;padding:.1rem .45rem;border-radius:.6rem;
color:#fff;font-weight:700;font-size:.75rem}
.CRITICAL{background:#b71c1c}.HIGH{background:#e65100}
.MEDIUM{background:#f9a825;color:#17202a}
.LOW{background:#0277bd}.INFO{background:#607d8b}
.card{border:1px solid #cfd8dc;border-radius:.5rem;padding:1rem;margin:.7rem 0}
.meta{color:#546e7a} ul{margin:.2rem 0}
"""

_JS = """
document.querySelectorAll('th[data-sort]').forEach(function(th){
 th.addEventListener('click',function(){
  var table=th.closest('table'), tbody=table.querySelector('tbody');
  var idx=Array.prototype.indexOf.call(th.parentNode.children,th);
  var dir=th.dataset.dir==='asc'?'desc':'asc'; th.dataset.dir=dir;
  var rows=Array.prototype.slice.call(tbody.rows);
  rows.sort(function(a,b){
    var av=a.cells[idx].dataset.v||a.cells[idx].textContent.trim();
    var bv=b.cells[idx].dataset.v||b.cells[idx].textContent.trim();
    return dir==='asc'?av.localeCompare(bv):bv.localeCompare(av);});
  rows.forEach(function(r){tbody.appendChild(r);});});});
"""

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def format_html(report: ReportData) -> str:
    counts = report.counts
    summary = ", ".join(
        f"{level}: {counts[level]}" for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    )
    role_rows = []
    for item in sorted(report.roles, key=lambda r: (-r.score, r.role.name)):
        role = item.role
        comps = "<br>".join(f"{_esc(label)} ({points})" for label, points in item.score_components)
        role_rows.append(
            "<tr>"
            f'<td data-v="{item.score}">{item.score}/100<br>'
            f'<span class="meta">{comps}</span></td>'
            f"<td>{_esc(role.cloud.upper())}<br>{_esc(role.name)}<br><code>{_esc(role.identifier)}</code></td>"
            f'<td>{_esc(item.who_can_match)}<br><span class="meta">'
            f"{_esc(', '.join(role.subjects) or '(derived / see evidence)')}</span></td>"
            f"<td>{'<br>'.join(_esc(u) for u in role.used_by) or '(none scanned)'}</td>"
            "</tr>"
        )
    finding_rows = []
    detail_cards = []
    for idx, finding in enumerate(report.findings):
        anchor = f"finding-{idx}"
        finding_rows.append(
            "<tr>"
            f'<td data-v="{_SEV_ORDER.get(finding.severity, 9)}">'
            f'<span class="badge {_esc(finding.severity)}">{_esc(finding.severity)}</span></td>'
            f'<td><a href="#{anchor}">{_esc(finding.code)}</a></td>'
            f"<td>{_esc(finding.cloud)} {_esc(finding.role_name)}</td>"
            f"<td>{_esc(finding.what)}</td>"
            "</tr>"
        )
        ev = "".join(f"<li>{_esc(e)}</li>" for e in finding.evidence)
        fix_block = f"<pre>{_esc(finding.fix)}</pre>" if finding.fix else ""
        detail_cards.append(
            f'<div class="card" id="{anchor}">'
            f'<h3><span class="badge {_esc(finding.severity)}">{_esc(finding.severity)}</span> '
            f"{_esc(finding.code)} - {_esc(finding.cloud)} {_esc(finding.role_name)}</h3>"
            f"<p><strong>What:</strong> {_esc(finding.what)}</p>"
            f"<p><strong>Why:</strong> {_esc(finding.why)}</p>"
            f"<p><strong>Evidence:</strong></p><ul>{ev}</ul>"
            f"<p><strong>Next step:</strong> {_esc(finding.next_step)}</p>"
            f"{fix_block}</div>"
        )
    input_rows = "".join(
        f"<tr><td><code>{_esc(i.path)}</code></td><td>{_esc(i.detected)}</td></tr>"
        for i in report.inputs
    )
    limits = "".join(f"<li>{_esc(x)}</li>" for x in LIMITS)
    empty_role_row = '<tr><td colspan="4">No roles found.</td></tr>'
    empty_finding_row = '<tr><td colspan="4">None.</td></tr>'
    role_tbody = "".join(role_rows) or empty_role_row
    finding_tbody = "".join(finding_rows) or empty_finding_row
    return (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>oidc-trust-mapper report</title>\n<style>{_CSS}</style>\n</head>\n<body>\n"
        "<h1>oidc-trust-mapper report</h1>\n"
        f"<p><strong>{_esc(report.verdict_line())}</strong></p>\n"
        f'<p class="meta">{_esc(summary)} | Roles mapped: {len(report.roles)} | '
        f"Workflow files scanned: {report.workflow_files} | "
        f"OIDC login uses: {len(report.workflows)}</p>\n"
        "<h2>Detected inputs</h2>\n"
        f"<table><thead><tr><th data-sort>Path</th><th data-sort>Detected as</th></tr></thead>"
        f"<tbody>{input_rows}</tbody></table>\n"
        "<h2>Role map: who can assume what</h2>\n"
        "<table><thead><tr>"
        "<th data-sort>Score (inputs shown)</th><th data-sort>Role</th>"
        "<th data-sort>Can be assumed by</th><th data-sort>Used by scanned workflows</th>"
        "</tr></thead>"
        f"<tbody>{role_tbody}</tbody></table>\n"
        "<h2>Findings (click a column header to sort)</h2>\n"
        "<table><thead><tr>"
        "<th data-sort>Severity</th><th data-sort>Code</th>"
        "<th data-sort>Role</th><th data-sort>What</th>"
        "</tr></thead>"
        f"<tbody>{finding_tbody}</tbody></table>\n"
        "<h2>Finding details</h2>\n"
        + ("\n".join(detail_cards) or "<p>None.</p>")
        + "\n<h2>Detection starting point (adapt to your SIEM)</h2>\n"
        f"<pre>{_esc(DETECTIONS['splunk'])}</pre><p>{_esc(DETECTIONS['note'])}</p>\n"
        f"<h2>Limits</h2><ul>{limits}</ul>\n"
        f"<script>{_JS}</script>\n</body>\n</html>\n"
    )
