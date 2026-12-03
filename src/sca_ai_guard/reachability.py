"""Static AST-based import reachability analysis for Python packages."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path

from .manifests import SKIP_DIRS

# Common PyPI package names whose top-level import name differs from package name.
PYPI_TO_IMPORT_MAP: dict[str, set[str]] = {
    "beautifulsoup4": {"bs4"},
    "google-genai": {"google"},
    "google-generativeai": {"google"},
    "langchain-community": {"langchain_community"},
    "langchain-core": {"langchain_core"},
    "langchain-openai": {"langchain_openai"},
    "opencv-python": {"cv2"},
    "pillow": {"PIL", "pil"},
    "protobuf": {"google"},
    "pycryptodome": {"Crypto"},
    "pyjwt": {"jwt"},
    "python-dateutil": {"dateutil"},
    "python-dotenv": {"dotenv"},
    "python-jose": {"jose"},
    "pyyaml": {"yaml"},
    "scikit-learn": {"sklearn"},
    "sentence-transformers": {"sentence_transformers"},
    "torch": {"torch"},
    "transformers": {"transformers"},
}


def candidate_import_names(package_name: str) -> set[str]:
    norm = package_name.strip().lower()
    names = {norm, norm.replace("-", "_"), norm.replace(".", "_")}
    if norm in PYPI_TO_IMPORT_MAP:
        names.update(PYPI_TO_IMPORT_MAP[norm])
    return {n.lower() for n in names}


def collect_python_imports(target_dir: Path) -> dict[str, list[str]]:
    """Return mapping of lowercased top-level imported module -> list of 'file:line'."""
    root = target_dir.resolve()
    imports: dict[str, list[str]] = defaultdict(list)

    for py_file in sorted(root.rglob("*.py")):
        try:
            rel = py_file.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            source = py_file.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(source, filename=str(rel))
        except SyntaxError:
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0].lower()
                    imports[top].append(f"{rel}:{node.lineno}")
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    top = node.module.split(".", 1)[0].lower()
                    imports[top].append(f"{rel}:{node.lineno}")

    return dict(imports)


def check_package_reachability(
    package_name: str,
    ecosystem: str,
    import_index: dict[str, list[str]],
) -> tuple[bool | None, list[str]]:
    """Determine if a Python dependency is imported anywhere in source code.

    Returns (None, []) for non-PyPI ecosystems (not yet statically indexed).
    """
    if ecosystem.lower() != "pypi":
        return None, []
    candidates = candidate_import_names(package_name)
    hits: list[str] = []
    for mod in candidates:
        if mod in import_index:
            hits.extend(import_index[mod])
    unique_hits = sorted(set(hits))
    return (len(unique_hits) > 0), unique_hits
