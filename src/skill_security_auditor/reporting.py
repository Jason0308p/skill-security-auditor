import html
import json
from dataclasses import asdict


def _data(report):
    return {"target": report.target, "risk_level": report.risk_level, "findings": [asdict(f) for f in report.findings]}


def render_json(report):
    return json.dumps(_data(report), indent=2, ensure_ascii=False)


def _md(value):
    escaped = html.escape(str(value), quote=True)
    for char in "\\`*_{}[]()#+-.!|>":
        escaped = escaped.replace(char, f"&#{ord(char)};")
    return escaped.replace("\r", " ").replace("\n", "&#10;")


def render_markdown(report):
    lines = ["# Skill Security Audit", "", f"- Target: `{_md(report.target)}`", f"- Risk: **{_md(report.risk_level.upper())}**", f"- Findings: {len(report.findings)}", ""]
    for finding in report.findings:
        lines += [f"## {_md(finding.severity.upper())} — {_md(finding.rule_id)}", f"Path: {_md(finding.path)}:{finding.line}", f"Message: {_md(finding.message)}", "", f"Evidence (plain text):\n\n    {_md(finding.evidence)}" if finding.evidence else "", ""]
    return "\n".join(lines).rstrip() + "\n"


def render_text(report):
    lines = [f"Target: {report.target}", f"Risk: {report.risk_level.upper()}", f"Findings: {len(report.findings)}"]
    lines.extend(f"{f.severity.upper()} {f.rule_id} {f.path}:{f.line} - {f.message}" for f in report.findings)
    return "\n".join(lines) + "\n"