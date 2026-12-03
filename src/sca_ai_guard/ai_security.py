"""Static AI/ML security and software supply-chain checks."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from .manifests import SKIP_DIRS
from .models import CodeFinding, Dependency

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".env",
    ".sh",
    ".cfg",
    ".ini",
}

# Built dynamically to avoid triggering secret scanners on rule definitions.
_SECRET_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("Google/Gemini API Key", re.compile(r"\bAI" + r"za[0-9A-Za-z\-_]{35}\b")),
    ("OpenAI-style API Key", re.compile(r"\bsk-" + r"(?:proj-)?[0-9A-Za-z\-_]{24,}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bgh" + r"[pousr]_[0-9A-Za-z]{36}\b")),
    ("AWS Access Key ID", re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b")),
]

_UNTRUSTED_HINT_RE = re.compile(
    r"\b(user_input|user_prompt|user_message|request\.|req\.|query_param|input_text)\b",
    re.IGNORECASE,
)


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _has_keyword_true(node: ast.Call, kw_name: str) -> bool:
    for kw in node.keywords:
        if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _has_safe_yaml_loader(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg == "Loader":
            src = ast.unparse(kw.value) if hasattr(ast, "unparse") else ""
            if "SafeLoader" in src or "CSafeLoader" in src:
                return True
    return False


def scan_python_ast(file_path: Path, root: Path) -> list[CodeFinding]:
    findings: list[CodeFinding] = []
    rel = str(file_path.relative_to(root))
    source = file_path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=rel)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node)

            # AI001: Unsafe model / pickle deserialization
            if name in {"pickle.load", "pickle.loads", "joblib.load", "cloudpickle.loads"}:
                findings.append(
                    CodeFinding(
                        rule_id="AI001",
                        title="Unsafe Model / Pickle Deserialization",
                        severity="HIGH",
                        file_path=rel,
                        line=node.lineno,
                        message=f"Call to `{name}` can execute arbitrary code when loading untrusted artifacts.",
                        remediation="Prefer `safetensors`, JSON, or ONNX formats; verify artifact checksums/signatures before loading.",
                        owasp_category="OWASP LLM04: Supply Chain",
                    )
                )
            elif name == "torch.load" and not _has_keyword_true(node, "weights_only"):
                findings.append(
                    CodeFinding(
                        rule_id="AI001",
                        title="Unsafe PyTorch Model Load (weights_only not enabled)",
                        severity="HIGH",
                        file_path=rel,
                        line=node.lineno,
                        message="`torch.load()` without `weights_only=True` allows arbitrary Pickle code execution.",
                        remediation="Pass `weights_only=True` to `torch.load()` or migrate model weights to `safetensors`.",
                        owasp_category="OWASP LLM04: Supply Chain",
                    )
                )

            # AI002: Unsafe YAML deserialization
            elif name == "yaml.load" and not _has_safe_yaml_loader(node):
                findings.append(
                    CodeFinding(
                        rule_id="AI002",
                        title="Unsafe YAML Deserialization",
                        severity="HIGH",
                        file_path=rel,
                        line=node.lineno,
                        message="`yaml.load()` without `Loader=yaml.SafeLoader` enables arbitrary object instantiation.",
                        remediation="Replace `yaml.load()` with `yaml.safe_load()` or pass `Loader=yaml.SafeLoader`.",
                        owasp_category="CWE-502: Deserialization of Untrusted Data",
                    )
                )

        # AI004: Heuristic prompt injection sink (direct f-string interpolation into prompt variable)
        elif isinstance(node, ast.Assign):
            target_names = [
                t.id.lower() for t in node.targets if isinstance(t, ast.Name)
            ]
            if any("prompt" in t for t in target_names) and isinstance(
                node.value, ast.JoinedStr
            ):
                expr_text = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
                if _UNTRUSTED_HINT_RE.search(expr_text):
                    findings.append(
                        CodeFinding(
                            rule_id="AI004",
                            title="Potential Prompt Injection via Direct String Interpolation",
                            severity="MEDIUM",
                            file_path=rel,
                            line=node.lineno,
                            message="Untrusted user input appears directly interpolated into a prompt template f-string.",
                            remediation="Separate system instructions from user data using structured role messages and delimit/validate untrusted inputs.",
                            owasp_category="OWASP LLM01: Prompt Injection",
                        )
                    )

    return findings


def scan_hardcoded_secrets(file_path: Path, root: Path) -> list[CodeFinding]:
    findings: list[CodeFinding] = []
    rel = str(file_path.relative_to(root))
    if file_path.name.endswith(".example"):
        return findings
    text = file_path.read_text(encoding="utf-8", errors="replace")
    for idx, line in enumerate(text.splitlines(), start=1):
        for label, pattern in _SECRET_RULES:
            if pattern.search(line):
                findings.append(
                    CodeFinding(
                        rule_id="AI003",
                        title=f"Potential Hardcoded Secret ({label})",
                        severity="CRITICAL",
                        file_path=rel,
                        line=idx,
                        message=f"Detected pattern matching a {label}. Never commit credentials or API keys to source control.",
                        remediation="Revoke/rotate the credential immediately and load secrets via environment variables or a secret manager.",
                        owasp_category="OWASP LLM02: Sensitive Information Disclosure",
                    )
                )
    return findings


def scan_unpinned_dependencies(dependencies: list[Dependency]) -> list[CodeFinding]:
    findings: list[CodeFinding] = []
    for dep in dependencies:
        if not dep.pinned:
            findings.append(
                CodeFinding(
                    rule_id="AI005",
                    title="Unpinned Dependency Version",
                    severity="LOW",
                    file_path=dep.source_file,
                    line=dep.line,
                    message=f"Dependency `{dep.raw_spec}` ({dep.ecosystem}) is not pinned to an exact version.",
                    remediation="Pin dependencies to exact versions (and lockfiles/hashes) to prevent silent supply-chain substitution.",
                    owasp_category="OWASP LLM04: Supply Chain",
                )
            )
    return findings


def run_ai_security_checks(
    target_dir: Path, dependencies: list[Dependency]
) -> list[CodeFinding]:
    root = target_dir.resolve()
    findings: list[CodeFinding] = []

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel.parts):
            continue

        if path.suffix.lower() == ".py":
            findings.extend(scan_python_ast(path, root))

        if path.suffix.lower() in TEXT_EXTENSIONS or path.name.startswith(".env"):
            findings.extend(scan_hardcoded_secrets(path, root))

    findings.extend(scan_unpinned_dependencies(dependencies))
    return findings
