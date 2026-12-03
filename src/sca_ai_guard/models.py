"""Core data models for SCA and AI security findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}


def normalise_severity(value: str | None) -> str:
    if not value:
        return "UNKNOWN"
    upper = value.strip().upper()
    if upper in SEVERITY_ORDER:
        return upper
    if upper == "MODERATE":
        return "MEDIUM"
    return "UNKNOWN"


@dataclass
class Dependency:
    name: str
    version: str | None
    ecosystem: str  # "PyPI" or "npm"
    source_file: str
    line: int
    pinned: bool
    raw_spec: str

    @property
    def purl(self) -> str:
        eco = "pypi" if self.ecosystem.lower() == "pypi" else "npm"
        ver = f"@{self.version}" if self.version else ""
        return f"pkg:{eco}/{self.name.lower()}{ver}"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["purl"] = self.purl
        return data


@dataclass
class Vulnerability:
    advisory_id: str
    package: str
    ecosystem: str
    installed_version: str | None
    severity: str
    summary: str
    fixed_version: str | None = None
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    reachable: bool | None = None
    reachable_locations: list[str] = field(default_factory=list)
    source_file: str = ""
    line: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CodeFinding:
    rule_id: str
    title: str
    severity: str
    file_path: str
    line: int
    message: str
    remediation: str
    owasp_category: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    target_path: str
    generated_at: str
    scanner_version: str
    dependencies: list[Dependency] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    code_findings: list[CodeFinding] = field(default_factory=list)
    ai_triage_summary: str | None = None
    warnings: list[str] = field(default_factory=list)

    def max_severity(self) -> str:
        best = "UNKNOWN"
        best_rank = 0
        for v in self.vulnerabilities:
            sev = normalise_severity(v.severity)
            if SEVERITY_ORDER[sev] > best_rank:
                best = sev
                best_rank = SEVERITY_ORDER[sev]
        for f in self.code_findings:
            sev = normalise_severity(f.severity)
            if SEVERITY_ORDER[sev] > best_rank:
                best = sev
                best_rank = SEVERITY_ORDER[sev]
        return best

    def summary_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        for v in self.vulnerabilities:
            counts[normalise_severity(v.severity)] += 1
        for f in self.code_findings:
            counts[normalise_severity(f.severity)] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_path": self.target_path,
            "generated_at": self.generated_at,
            "scanner_version": self.scanner_version,
            "summary": {
                "dependencies": len(self.dependencies),
                "vulnerabilities": len(self.vulnerabilities),
                "reachable_vulnerabilities": sum(
                    1 for v in self.vulnerabilities if v.reachable is True
                ),
                "code_findings": len(self.code_findings),
                "by_severity": self.summary_counts(),
            },
            "dependencies": [d.to_dict() for d in self.dependencies],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "code_findings": [f.to_dict() for f in self.code_findings],
            "ai_triage_summary": self.ai_triage_summary,
            "warnings": self.warnings,
        }
