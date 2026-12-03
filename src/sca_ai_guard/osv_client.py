"""OSV.dev API client and offline advisory matcher."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .models import Dependency, Vulnerability, normalise_severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"


def _extract_severity(vuln_obj: dict[str, Any]) -> str:
    db_specific = vuln_obj.get("database_specific", {})
    if isinstance(db_specific, dict) and db_specific.get("severity"):
        return normalise_severity(str(db_specific["severity"]))

    for sev_entry in vuln_obj.get("severity", []) or []:
        score_str = str(sev_entry.get("score", ""))
        # Quick CVSS base score fallback if numeric score is present
        try:
            score = float(score_str)
            if score >= 9.0:
                return "CRITICAL"
            if score >= 7.0:
                return "HIGH"
            if score >= 4.0:
                return "MEDIUM"
            if score > 0:
                return "LOW"
        except ValueError:
            pass
    return "UNKNOWN"


def _extract_fixed_version(vuln_obj: dict[str, Any], package_name: str) -> str | None:
    target = package_name.lower()
    for affected in vuln_obj.get("affected", []) or []:
        pkg = affected.get("package", {})
        if str(pkg.get("name", "")).lower() != target:
            continue
        for r in affected.get("ranges", []) or []:
            for event in r.get("events", []) or []:
                if "fixed" in event:
                    return str(event["fixed"])
    return None


def _http_json(
    url: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    headers = {"Accept": "application/json", "User-Agent": "sca-ai-guard/0.1.0"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def query_osv_live(
    dependencies: list[Dependency],
    timeout: float = 10.0,
) -> tuple[list[Vulnerability], list[str]]:
    """Query OSV.dev batch API for dependencies with resolved versions."""
    warnings: list[str] = []
    queryable = [d for d in dependencies if d.version]
    if not queryable:
        return [], warnings

    queries = [
        {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
        for d in queryable
    ]
    try:
        batch_resp = _http_json(OSV_BATCH_URL, {"queries": queries}, timeout=timeout)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        warnings.append(f"OSV.dev lookup skipped due to network/API error: {exc}")
        return [], warnings

    results = batch_resp.get("results", [])
    vulns: list[Vulnerability] = []
    unique_ids: list[str] = []
    seen_ids: set[str] = set()
    for res in results:
        for stub in res.get("vulns", []) or []:
            vid = str(stub.get("id", ""))
            if vid and vid not in seen_ids:
                seen_ids.add(vid)
                unique_ids.append(vid)

    def _fetch_detail(vid: str) -> tuple[str, dict[str, Any]]:
        try:
            return vid, _http_json(OSV_VULN_URL.format(vuln_id=vid), timeout=timeout)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return vid, {"id": vid}

    detail_cache: dict[str, dict[str, Any]] = {}
    if unique_ids:
        with ThreadPoolExecutor(max_workers=min(8, len(unique_ids))) as pool:
            for vid, detail in pool.map(_fetch_detail, unique_ids):
                detail_cache[vid] = detail

    for dep, res in zip(queryable, results):
        for stub in res.get("vulns", []) or []:
            vid = str(stub.get("id", ""))
            if not vid:
                continue
            full = detail_cache.get(vid, stub)
            refs = [
                str(r.get("url"))
                for r in (full.get("references") or [])
                if isinstance(r, dict) and r.get("url")
            ][:5]
            vulns.append(
                Vulnerability(
                    advisory_id=vid,
                    package=dep.name,
                    ecosystem=dep.ecosystem,
                    installed_version=dep.version,
                    severity=_extract_severity(full),
                    summary=str(
                        full.get("summary")
                        or full.get("details", "Vulnerability reported by OSV.dev")[:180]
                    ),
                    fixed_version=_extract_fixed_version(full, dep.name),
                    aliases=[str(a) for a in (full.get("aliases") or [])],
                    references=refs,
                    source_file=dep.source_file,
                    line=dep.line,
                )
            )
    return vulns, warnings


def query_offline_advisories(
    dependencies: list[Dependency],
    advisories_path: Path,
) -> list[Vulnerability]:
    """Match dependencies against a local JSON advisory database."""
    raw = json.loads(advisories_path.read_text(encoding="utf-8"))
    entries = raw.get("advisories", []) if isinstance(raw, dict) else raw
    vulns: list[Vulnerability] = []

    for dep in dependencies:
        for adv in entries:
            if (
                str(adv.get("package", "")).lower() == dep.name.lower()
                and str(adv.get("ecosystem", "")).lower() == dep.ecosystem.lower()
            ):
                affected_versions = adv.get("affected_versions", [])
                if affected_versions and dep.version not in affected_versions:
                    continue
                vulns.append(
                    Vulnerability(
                        advisory_id=str(adv.get("id", "LOCAL-ADV")),
                        package=dep.name,
                        ecosystem=dep.ecosystem,
                        installed_version=dep.version,
                        severity=normalise_severity(adv.get("severity")),
                        summary=str(adv.get("summary", "Matched offline advisory")),
                        fixed_version=adv.get("fixed_version"),
                        aliases=[str(a) for a in adv.get("aliases", [])],
                        references=[str(r) for r in adv.get("references", [])],
                        source_file=dep.source_file,
                        line=dep.line,
                    )
                )
    return vulns
