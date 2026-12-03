"""Dependency manifest parsers for Python (PyPI) and Node.js (npm)."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from .models import Dependency

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".tox",
}

_PEP508_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:(===|==|>=|<=|~=|!=|>|<)\s*([^\s;,#]+))?"
)


def _should_skip(path: Path, root: Path) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts
    return any(part in SKIP_DIRS for part in rel_parts)


def parse_pep508_spec(spec: str, source_file: str, line: int) -> Dependency | None:
    cleaned = spec.split("#", 1)[0].strip()
    if not cleaned or cleaned.startswith(("-", "git+", "http://", "https://")):
        return None
    # Strip environment markers after ';'
    main_part = cleaned.split(";", 1)[0].strip()
    match = _PEP508_RE.match(main_part)
    if not match:
        return None
    name, op, version = match.group(1), match.group(2), match.group(3)
    if version:
        version = version.split(",", 1)[0].strip()
    pinned = op in ("==", "===") and bool(version) and "*" not in (version or "")
    return Dependency(
        name=name,
        version=version,
        ecosystem="PyPI",
        source_file=source_file,
        line=line,
        pinned=pinned,
        raw_spec=main_part,
    )


def parse_requirements_txt(file_path: Path, root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    rel = str(file_path.relative_to(root))
    text = file_path.read_text(encoding="utf-8", errors="replace")
    for idx, line in enumerate(text.splitlines(), start=1):
        dep = parse_pep508_spec(line, rel, idx)
        if dep:
            deps.append(dep)
    return deps


def parse_pyproject_toml(file_path: Path, root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    rel = str(file_path.relative_to(root))
    raw_bytes = file_path.read_bytes()
    try:
        data = tomllib.loads(raw_bytes.decode("utf-8", errors="replace"))
    except tomllib.TOMLDecodeError:
        return deps

    project = data.get("project", {})
    if not isinstance(project, dict):
        return deps

    all_specs: list[str] = []
    base_deps = project.get("dependencies", [])
    if isinstance(base_deps, list):
        all_specs.extend(str(s) for s in base_deps)

    opt_deps = project.get("optional-dependencies", {})
    if isinstance(opt_deps, dict):
        for group_specs in opt_deps.values():
            if isinstance(group_specs, list):
                all_specs.extend(str(s) for s in group_specs)

    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    for spec in all_specs:
        line_no = 1
        for i, line in enumerate(lines, start=1):
            if spec in line:
                line_no = i
                break
        dep = parse_pep508_spec(spec, rel, line_no)
        if dep:
            deps.append(dep)
    return deps


def parse_package_json(file_path: Path, root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    rel = str(file_path.relative_to(root))
    text = file_path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return deps

    lines = text.splitlines()
    for section in ("dependencies", "devDependencies"):
        entries = data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for pkg_name, raw_ver in entries.items():
            ver_str = str(raw_ver).strip()
            exact_match = re.match(r"^(\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?)$", ver_str)
            pinned = bool(exact_match)
            clean_ver_match = re.search(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?)", ver_str)
            clean_ver = clean_ver_match.group(1) if clean_ver_match else None
            line_no = 1
            for i, line in enumerate(lines, start=1):
                if f'"{pkg_name}"' in line:
                    line_no = i
                    break
            deps.append(
                Dependency(
                    name=pkg_name,
                    version=clean_ver,
                    ecosystem="npm",
                    source_file=rel,
                    line=line_no,
                    pinned=pinned,
                    raw_spec=f"{pkg_name}@{ver_str}",
                )
            )
    return deps


def discover_dependencies(target_dir: Path) -> list[Dependency]:
    """Walk target_dir and extract dependencies from supported manifests."""
    root = target_dir.resolve()
    found: list[Dependency] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or _should_skip(path, root):
            continue
        name = path.name.lower()
        if name == "requirements.txt" or (
            name.startswith("requirements") and name.endswith(".txt")
        ):
            found.extend(parse_requirements_txt(path, root))
        elif name == "pyproject.toml":
            found.extend(parse_pyproject_toml(path, root))
        elif name == "package.json":
            found.extend(parse_package_json(path, root))
    return found
