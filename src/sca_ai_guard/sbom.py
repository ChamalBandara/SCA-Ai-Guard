"""CycloneDX 1.5 JSON SBOM generator."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .models import Dependency


def build_cyclonedx_sbom(
    project_name: str, dependencies: list[Dependency]
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON Software Bill of Materials."""
    seen: set[tuple[str, str, str | None]] = set()
    components: list[dict[str, Any]] = []

    for dep in dependencies:
        key = (dep.ecosystem.lower(), dep.name.lower(), dep.version)
        if key in seen:
            continue
        seen.add(key)
        comp: dict[str, Any] = {
            "type": "library",
            "name": dep.name,
            "purl": dep.purl,
            "properties": [
                {"name": "sca_ai_guard:ecosystem", "value": dep.ecosystem},
                {"name": "sca_ai_guard:source_file", "value": dep.source_file},
                {"name": "sca_ai_guard:pinned", "value": str(dep.pinned).lower()},
            ],
        }
        if dep.version:
            comp["version"] = dep.version
        components.append(comp)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "sca-ai-guard",
                    "name": "sca-ai-guard",
                    "version": __version__,
                }
            ],
            "component": {
                "type": "application",
                "name": project_name,
            },
        },
        "components": components,
    }
