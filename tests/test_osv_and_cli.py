"""Integration tests for OSV mocking, Gemini triage mocking, and CLI exit codes."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sca_ai_guard.cli import main, run_scan
from sca_ai_guard.gemini_triage import generate_gemini_triage
from sca_ai_guard.models import Dependency, ScanReport
from sca_ai_guard.osv_client import query_osv_live


class TestOsvGeminiAndCli(unittest.TestCase):
    def test_osv_live_client_mocked(self) -> None:
        deps = [
            Dependency("PyYAML", "5.3.1", "PyPI", "requirements.txt", 1, True, "PyYAML==5.3.1")
        ]

        def fake_http(url: str, payload=None, timeout=10.0):
            if "querybatch" in url:
                return {"results": [{"vulns": [{"id": "PYSEC-2020-96"}]}]}
            return {
                "id": "PYSEC-2020-96",
                "summary": "Arbitrary code execution",
                "database_specific": {"severity": "CRITICAL"},
                "aliases": ["CVE-2020-14343"],
                "affected": [
                    {
                        "package": {"name": "PyYAML"},
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "5.4"}]}],
                    }
                ],
                "references": [{"url": "https://osv.dev/vulnerability/PYSEC-2020-96"}],
            }

        with mock.patch("sca_ai_guard.osv_client._http_json", side_effect=fake_http):
            vulns, warnings = query_osv_live(deps)

        self.assertEqual(warnings, [])
        self.assertEqual(len(vulns), 1)
        self.assertEqual(vulns[0].severity, "CRITICAL")
        self.assertEqual(vulns[0].fixed_version, "5.4")

    def test_gemini_triage_skips_cleanly_without_env_key(self) -> None:
        report = ScanReport(
            target_path="/tmp/demo",
            generated_at="2026-12-03T00:00:00Z",
            scanner_version="0.1.0",
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            summary, warning = generate_gemini_triage(report)
        self.assertIsNone(summary)
        self.assertIn("GEMINI_API_KEY", warning or "")

    def test_cli_offline_advisories_sarif_sbom_and_fail_gate(self) -> None:
        sample_dir = Path(__file__).resolve().parent.parent / "examples" / "vulnerable_sample"
        advisories = sample_dir / "offline_advisories.json"

        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "report.json"
            out_sbom = Path(tmp) / "sbom.cdx.json"
            out_sarif = Path(tmp) / "results.sarif"

            exit_code = main(
                [
                    "scan",
                    str(sample_dir),
                    "--advisories",
                    str(advisories),
                    "--format",
                    "json",
                    "--out",
                    str(out_json),
                    "--sbom",
                    str(out_sbom),
                    "--sarif",
                    str(out_sarif),
                    "--fail-on",
                    "high",
                ]
            )
            self.assertEqual(exit_code, 1)

            report_data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report_data["summary"]["vulnerabilities"], 2)
            self.assertEqual(report_data["summary"]["reachable_vulnerabilities"], 1)

            sbom_data = json.loads(out_sbom.read_text(encoding="utf-8"))
            self.assertEqual(sbom_data["bomFormat"], "CycloneDX")
            self.assertEqual(len(sbom_data["components"]), 4)

            sarif_data = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif_data["runs"][0]["results"]), 5)

    def test_cli_self_scan_passes_on_src(self) -> None:
        src_dir = Path(__file__).resolve().parent.parent / "src"
        report = run_scan(src_dir, offline=True)
        self.assertEqual(report.vulnerabilities, [])
        self.assertEqual(report.code_findings, [])


if __name__ == "__main__":
    unittest.main()
