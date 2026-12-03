"""Optional Gemini API triage advisor (environment-variable key only)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from .models import ScanReport

GEMINI_API_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/"
    "{model}:generateContent"
)


def build_triage_prompt(report: ScanReport) -> str:
    """Create a sanitised metadata-only prompt (never includes source code or secrets)."""
    vuln_lines = [
        f"- {v.advisory_id} | {v.package}=={v.installed_version} ({v.ecosystem}) | "
        f"severity={v.severity} | reachable={v.reachable} | fixed={v.fixed_version}"
        for v in report.vulnerabilities[:25]
    ]
    code_lines = [
        f"- {f.rule_id} | {f.title} | severity={f.severity} | "
        f"file={f.file_path}:{f.line} | owasp={f.owasp_category}"
        for f in report.code_findings[:25]
    ]
    return (
        "You are a senior DevSecOps & AI Security engineer. Given these sanitised "
        "SCA and AI security findings, write a concise prioritized remediation plan "
        "(under 200 words) ranking reachable critical/high risks first:\n\n"
        "Vulnerabilities:\n"
        + ("\n".join(vuln_lines) if vuln_lines else "- None")
        + "\n\nAI/Supply-Chain Code Findings:\n"
        + ("\n".join(code_lines) if code_lines else "- None")
    )


def generate_gemini_triage(
    report: ScanReport,
    model: str = "gemini-2.5-flash",
    timeout: float = 15.0,
) -> tuple[str | None, str | None]:
    """Call Gemini API using GEMINI_API_KEY env var. Returns (summary, warning)."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return (
            None,
            "AI triage skipped: set GEMINI_API_KEY in your environment to enable Gemini summaries.",
        )

    if not report.vulnerabilities and not report.code_findings:
        return "No security findings detected; no remediation actions required.", None

    url = GEMINI_API_TEMPLATE.format(model=model)
    payload: dict[str, Any] = {
        "contents": [{"parts": [{"text": build_triage_prompt(report)}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 400},
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        candidates = body.get("candidates", [])
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            text = "\n".join(str(p.get("text", "")) for p in parts if p.get("text"))
            if text.strip():
                return text.strip(), None
        return None, "Gemini API returned an empty triage response."
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return None, f"Gemini AI triage failed: {exc}"
