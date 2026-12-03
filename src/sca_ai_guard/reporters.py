"""Markdown and JSON report renderers."""

from __future__ import annotations

import json

from .models import ScanReport


def render_markdown(report: ScanReport) -> str:
    counts = report.summary_counts()
    reachable_count = sum(1 for v in report.vulnerabilities if v.reachable is True)

    lines: list[str] = [
        "# sca-ai-guard Security Report",
        "",
        f"- **Target:** `{report.target_path}`",
        f"- **Generated:** `{report.generated_at}`",
        f"- **Scanner Version:** `{report.scanner_version}`",
        f"- **Dependencies Discovered:** `{len(report.dependencies)}`",
        f"- **SCA Vulnerabilities:** `{len(report.vulnerabilities)}` (`{reachable_count}` statically reachable)",
        f"- **AI / Supply-Chain Code Findings:** `{len(report.code_findings)}`",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Unknown |",
        "| :---: | :---: | :---: | :---: | :---: |",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['UNKNOWN']} |",
        "",
    ]

    if report.warnings:
        lines.append("## Warnings")
        lines.append("")
        for w in report.warnings:
            lines.append(f"- {w}")
        lines.append("")

    lines.append("## SCA Vulnerabilities")
    lines.append("")
    if not report.vulnerabilities:
        lines.append("No known dependency vulnerabilities found.")
    else:
        lines.append(
            "| Advisory | Package | Installed | Fixed | Severity | Reachable | Locations |"
        )
        lines.append("| :--- | :--- | :--- | :--- | :---: | :---: | :--- |")
        for v in report.vulnerabilities:
            reach_str = (
                "Yes"
                if v.reachable is True
                else ("No" if v.reachable is False else "N/A")
            )
            locs = ", ".join(f"`{loc}`" for loc in v.reachable_locations[:3]) or "—"
            lines.append(
                f"| `{v.advisory_id}` | `{v.package}` ({v.ecosystem}) | "
                f"`{v.installed_version or '?'}` | `{v.fixed_version or 'unverified'}` | "
                f"**{v.severity}** | {reach_str} | {locs} |"
            )
    lines.append("")

    lines.append("## AI Security & Supply-Chain Code Findings")
    lines.append("")
    if not report.code_findings:
        lines.append("No static AI/supply-chain findings detected.")
    else:
        lines.append("| Rule | Severity | Location | Finding | OWASP / CWE |")
        lines.append("| :--- | :---: | :--- | :--- | :--- |")
        for f in report.code_findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | `{f.file_path}:{f.line}` | "
                f"{f.title} | {f.owasp_category or '—'} |"
            )
    lines.append("")

    if report.ai_triage_summary:
        lines.append("## Gemini AI Triage & Remediation Summary")
        lines.append("")
        lines.append(report.ai_triage_summary)
        lines.append("")

    return "\n".join(lines)


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)
