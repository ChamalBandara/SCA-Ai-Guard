"""Command-line interface for sca-ai-guard."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import __version__
from .ai_security import run_ai_security_checks
from .gemini_triage import generate_gemini_triage
from .manifests import discover_dependencies
from .models import SEVERITY_ORDER, ScanReport, normalise_severity
from .osv_client import query_offline_advisories, query_osv_live
from .reachability import check_package_reachability, collect_python_imports
from .reporters import render_json, render_markdown
from .sarif import build_sarif
from .sbom import build_cyclonedx_sbom


def run_scan(
    target: Path,
    offline: bool = False,
    advisories_file: Path | None = None,
    ai_triage: bool = False,
    gemini_model: str = "gemini-2.5-flash",
) -> ScanReport:
    root = target.resolve()
    dependencies = discover_dependencies(root)
    warnings: list[str] = []

    if advisories_file is not None:
        vulns = query_offline_advisories(dependencies, advisories_file)
    elif offline:
        vulns = []
        warnings.append("Offline mode enabled without --advisories; OSV lookup skipped.")
    else:
        vulns, osv_warnings = query_osv_live(dependencies)
        warnings.extend(osv_warnings)

    import_index = collect_python_imports(root)
    for v in vulns:
        reachable, locations = check_package_reachability(
            v.package, v.ecosystem, import_index
        )
        v.reachable = reachable
        v.reachable_locations = locations

    code_findings = run_ai_security_checks(root, dependencies)

    report = ScanReport(
        target_path=str(root),
        generated_at=datetime.now(timezone.utc).isoformat(),
        scanner_version=__version__,
        dependencies=dependencies,
        vulnerabilities=vulns,
        code_findings=code_findings,
        warnings=warnings,
    )

    if ai_triage:
        summary, triage_warning = generate_gemini_triage(report, model=gemini_model)
        report.ai_triage_summary = summary
        if triage_warning:
            report.warnings.append(triage_warning)

    return report


def should_fail(report: ScanReport, fail_on: str) -> bool:
    if fail_on.lower() == "none":
        return False
    threshold = SEVERITY_ORDER.get(normalise_severity(fail_on), 3)
    return SEVERITY_ORDER.get(report.max_severity(), 0) >= threshold


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sca-ai-guard",
        description="Reachability-aware SCA & AI Security CLI scanner with CycloneDX SBOM and SARIF output.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run SCA, reachability, and AI security checks.")
    scan_p.add_argument("target", nargs="?", default=".", help="Path to repository or directory.")
    scan_p.add_argument("--offline", action="store_true", help="Skip live OSV.dev queries.")
    scan_p.add_argument("--advisories", type=Path, help="Local JSON advisory file for offline/deterministic SCA.")
    scan_p.add_argument(
        "--format",
        choices=["markdown", "json", "sarif"],
        default="markdown",
        help="Primary output format.",
    )
    scan_p.add_argument("--out", type=Path, help="Write primary report to file instead of stdout.")
    scan_p.add_argument("--sbom", type=Path, help="Also write a CycloneDX 1.5 JSON SBOM to this path.")
    scan_p.add_argument("--sarif", type=Path, help="Also write SARIF 2.1.0 output to this path.")
    scan_p.add_argument("--ai-triage", action="store_true", help="Generate Gemini remediation summary (requires GEMINI_API_KEY env var).")
    scan_p.add_argument("--gemini-model", default="gemini-2.5-flash", help="Gemini model ID for --ai-triage.")
    scan_p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )

    sbom_p = sub.add_parser("sbom", help="Generate a CycloneDX 1.5 JSON SBOM only.")
    sbom_p.add_argument("target", nargs="?", default=".", help="Path to repository or directory.")
    sbom_p.add_argument("--out", type=Path, help="Output file path (defaults to stdout).")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    target = Path(args.target)

    if not target.exists() or not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 2

    if args.command == "sbom":
        deps = discover_dependencies(target)
        sbom_doc = build_cyclonedx_sbom(target.resolve().name, deps)
        rendered = json.dumps(sbom_doc, indent=2)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0

    report = run_scan(
        target=target,
        offline=args.offline,
        advisories_file=args.advisories,
        ai_triage=args.ai_triage,
        gemini_model=args.gemini_model,
    )

    if args.sbom:
        args.sbom.parent.mkdir(parents=True, exist_ok=True)
        sbom_doc = build_cyclonedx_sbom(target.resolve().name, report.dependencies)
        args.sbom.write_text(json.dumps(sbom_doc, indent=2) + "\n", encoding="utf-8")

    if args.sarif:
        args.sarif.parent.mkdir(parents=True, exist_ok=True)
        args.sarif.write_text(json.dumps(build_sarif(report), indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        output = render_json(report)
    elif args.format == "sarif":
        output = json.dumps(build_sarif(report), indent=2)
    else:
        output = render_markdown(report)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    return 1 if should_fail(report, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
