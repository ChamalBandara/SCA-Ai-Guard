# sca-ai-guard

**Reachability-aware Software Composition Analysis (SCA) and AI Security CLI scanner** with **CycloneDX 1.5 SBOM**, **SARIF 2.1.0**, and optional **Gemini AI triage** support.

---

## Problem Statement

Modern engineering teams shipping AI-enabled applications face two overlapping security bottlenecks:
1. **SCA Alert Fatigue:** Traditional dependency scanners flag every vulnerable library in a manifest without indicating whether the package is actually imported in application code.
2. **AI & Model Supply-Chain Blind Spots:** Standard linters frequently miss unsafe model deserialization (`torch.load` without `weights_only=True`, `pickle.load`), hardcoded LLM API keys, unpinned ML dependencies, and direct prompt interpolation patterns aligned with the **OWASP Top 10 for LLM Applications**.

`sca-ai-guard` combines dependency scanning, Python AST import reachability, static AI/ML security rules, SBOM generation, and GitHub Code Scanning SARIF export in a lightweight, **zero-external-dependency Python 3.11+ core**.

---

## Architecture

```mermaid
flowchart LR
    Repo["Target Repository\n(Manifests + Source Code)"] --> Manifests["Manifest Parsers\nrequirements.txt / pyproject.toml / package.json"]
    Repo --> AST["Python AST Analyser\nImport Reachability + AI Rules"]
    Manifests --> OSV["OSV.dev Batch API\n(or --offline Advisory DB)"]
    Manifests --> SBOM["CycloneDX 1.5 SBOM"]
    OSV --> Correlator["Risk & Reachability Correlator"]
    AST --> Correlator
    Correlator --> Gemini["Optional Gemini Triage\n(Metadata-Only via GEMINI_API_KEY)"]
    Correlator --> Outputs["Markdown / JSON / SARIF 2.1.0\n+ CI Exit Gate (--fail-on)"]
    Gemini --> Outputs
```

### Built-In Security Checks
| Rule ID | Category | Severity | What It Detects |
| :--- | :--- | :---: | :--- |
| `SCA/*` | Software Composition Analysis | Advisory | Known CVEs via OSV.dev (or offline advisory DB), enriched with Python import reachability |
| `AI001` | OWASP LLM04: Supply Chain | HIGH | `pickle.load`/`loads`, `joblib.load`, `torch.load()` without `weights_only=True` |
| `AI002` | CWE-502: Unsafe Deserialization | HIGH | `yaml.load()` without `SafeLoader` |
| `AI003` | OWASP LLM02: Secret Exposure | CRITICAL | Potential hardcoded Gemini, OpenAI, GitHub, or AWS credentials |
| `AI004` | OWASP LLM01: Prompt Injection | MEDIUM | Heuristic warning for untrusted user input interpolated directly into prompt f-strings |
| `AI005` | OWASP LLM04: Supply Chain | LOW | Unpinned dependency versions in manifests |

---

## Quickstart & Setup

Requires **Python 3.11+** (standard library only; no runtime pip dependencies required).

```bash
git clone https://github.com/ChamalBandara/SCA-Ai-Guard.git
cd SCA-Ai-Guard

# Option A: Run directly without installing
PYTHONPATH=src python3 -m sca_ai_guard --help

# Option B: Editable install into a virtual environment
python3 -m venv .venv
source .venv/bin/activate
pip install --no-deps -e .
sca-ai-guard --version
```

### Container Usage
```bash
docker build -t sca-ai-guard:local .
docker run --rm -v "$(pwd):/workspace:ro" sca-ai-guard:local scan /workspace --offline
```

---

## Usage Examples

### 1. Run a Live SCA + AI Security Scan (OSV.dev + SBOM + SARIF)
```bash
sca-ai-guard scan . \
  --format markdown \
  --sbom reports/sbom.cdx.json \
  --sarif reports/sca-ai-guard.sarif \
  --fail-on high
```

### 2. Run Deterministic Offline Demo Against the Included Example
```bash
PYTHONPATH=src python3 -m sca_ai_guard scan examples/vulnerable_sample \
  --advisories examples/vulnerable_sample/offline_advisories.json \
  --format markdown \
  --fail-on none
```

### 3. Generate Only a CycloneDX 1.5 SBOM
```bash
sca-ai-guard sbom . --out reports/sbom.cdx.json
```

### 4. Enable Optional Gemini AI Remediation Summary
Copy `.env.example` or export `GEMINI_API_KEY` in your shell (never commit keys):
```bash
export GEMINI_API_KEY="your_key_here"
sca-ai-guard scan . --ai-triage --gemini-model gemini-2.5-flash
```

---

## Security & Governance Controls

- **Zero Hardcoded Secrets:** `GEMINI_API_KEY` is read exclusively from environment variables via the `x-goog-api-key` header.
- **Metadata-Only AI Triage:** `--ai-triage` transmits only sanitised advisory IDs, package names, and rule titles—never raw source code or secrets.
- **Hardened Container:** `Dockerfile` runs as an unprivileged `appuser` (`python:3.12-slim`).
- **Self-Scanning CI/CD:** `.github/workflows/ci.yml` runs unit tests across Python 3.11–3.13, **Gitleaks**, **Trivy**, and a self-scan with SARIF + CycloneDX SBOM upload.

---

## Testing

Run the full unit and integration test suite (all network calls are mocked for deterministic offline execution):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## Known Limitations

- **Reachability Scope:** Static AST reachability currently checks top-level Python module imports (`PyPI` ecosystem). It does not yet perform full inter-procedural call-graph tracing or JavaScript/TypeScript import indexing.
- **Transitive Dependencies:** Manifest parsing inspects direct declarations (`requirements.txt`, `pyproject.toml`, `package.json`); lockfile transitive graph resolution (`poetry.lock`, `package-lock.json` v3 trees) is planned for v0.2.
- **Prompt Injection Rule (`AI004`):** Uses a static AST f-string heuristic and may produce false positives/negatives compared to full taint analysis or runtime guardrails.

---

## Roadmap

- [ ] Lockfile transitive dependency graph parsing (`package-lock.json`, `poetry.lock`, `uv.lock`)
- [ ] EPSS and CISA KEV live risk enrichment alongside OSV.dev
- [ ] Function-level call-graph reachability and JS/TS import indexing
- [ ] Reusable GitHub Action (`action.yml`) for one-line PR commenting
- [ ] MCP server config and AI-BOM (`safetensors` / model manifest) auditing

---

## License

MIT — see [LICENSE](LICENSE).
