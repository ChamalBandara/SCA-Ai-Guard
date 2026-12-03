"""SARIF 2.1.0 exporter for GitHub Code Scanning integration."""

from __future__ import annotations

from typing import Any

from . import __version__
from .models import ScanReport, normalise_severity


def _sarif_level(severity: str) -> str:
    sev = normalise_severity(severity)
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def build_sarif(report: ScanReport) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for vuln in report.vulnerabilities:
        rule_id = f"SCA/{vuln.advisory_id}"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "shortDescription": {
                    "text": f"Vulnerable dependency {vuln.package} ({vuln.advisory_id})"
                },
                "fullDescription": {"text": vuln.summary},
                "properties": {
                    "tags": ["security", "sca", vuln.ecosystem.lower()],
                    "security-severity": _security_severity_score(vuln.severity),
                },
            }

        reach_note = (
            f" Reachable in: {', '.join(vuln.reachable_locations[:3])}."
            if vuln.reachable is True
            else (" Not statically imported in Python source." if vuln.reachable is False else "")
        )
        fix_note = f" Fixed in: {vuln.fixed_version}." if vuln.fixed_version else ""
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(vuln.severity),
                "message": {
                    "text": (
                        f"[{vuln.severity}] {vuln.package}=={vuln.installed_version} "
                        f"affected by {vuln.advisory_id}: {vuln.summary}.{reach_note}{fix_note}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": vuln.source_file or "requirements.txt"},
                            "region": {"startLine": max(1, vuln.line)},
                        }
                    }
                ],
            }
        )

    for finding in report.code_findings:
        if finding.rule_id not in rules_map:
            rules_map[finding.rule_id] = {
                "id": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.remediation},
                "properties": {
                    "tags": ["security", "ai-security", finding.owasp_category or "supply-chain"],
                    "security-severity": _security_severity_score(finding.severity),
                },
            }
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _sarif_level(finding.severity),
                "message": {
                    "text": f"[{finding.severity}] {finding.message} Remediation: {finding.remediation}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.file_path},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sca-ai-guard",
                        "version": __version__,
                        "informationUri": "https://github.com/ChamalBandara/SCA-Ai-Guard",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _security_severity_score(severity: str) -> str:
    sev = normalise_severity(severity)
    return {
        "CRITICAL": "9.5",
        "HIGH": "7.5",
        "MEDIUM": "5.0",
        "LOW": "2.5",
    }.get(sev, "1.0")
