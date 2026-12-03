"""Unit tests for CycloneDX SBOM and SARIF 2.1.0 generation."""

from __future__ import annotations

import unittest

from sca_ai_guard.models import CodeFinding, Dependency, ScanReport, Vulnerability
from sca_ai_guard.sarif import build_sarif
from sca_ai_guard.sbom import build_cyclonedx_sbom


class TestSbomAndSarif(unittest.TestCase):
    def test_cyclonedx_sbom_structure(self) -> None:
        deps = [
            Dependency("PyYAML", "6.0.2", "PyPI", "requirements.txt", 1, True, "PyYAML==6.0.2"),
            Dependency("PyYAML", "6.0.2", "PyPI", "pyproject.toml", 4, True, "PyYAML==6.0.2"),
            Dependency("express", "4.19.2", "npm", "package.json", 3, True, "express@4.19.2"),
        ]
        sbom = build_cyclonedx_sbom("demo-app", deps)
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertEqual(len(sbom["components"]), 2)
        purls = {c["purl"] for c in sbom["components"]}
        self.assertEqual(purls, {"pkg:pypi/pyyaml@6.0.2", "pkg:npm/express@4.19.2"})

    def test_sarif_export_structure(self) -> None:
        report = ScanReport(
            target_path="/demo",
            generated_at="2026-12-03T00:00:00Z",
            scanner_version="0.1.0",
            vulnerabilities=[
                Vulnerability(
                    advisory_id="GHSA-1234",
                    package="PyYAML",
                    ecosystem="PyPI",
                    installed_version="5.3.1",
                    severity="CRITICAL",
                    summary="RCE in PyYAML",
                    fixed_version="5.4",
                    reachable=True,
                    reachable_locations=["app.py:5"],
                    source_file="requirements.txt",
                    line=2,
                )
            ],
            code_findings=[
                CodeFinding(
                    rule_id="AI001",
                    title="Unsafe torch.load",
                    severity="HIGH",
                    file_path="app.py",
                    line=10,
                    message="weights_only not set",
                    remediation="Pass weights_only=True",
                    owasp_category="OWASP LLM04",
                )
            ],
        )
        sarif = build_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(len(run["results"]), 2)
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertEqual(run["results"][1]["ruleId"], "AI001")


if __name__ == "__main__":
    unittest.main()
