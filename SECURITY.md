# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use GitHub's private vulnerability reporting feature on this repository or contact the repository owner directly with:

1. A clear description of the issue and affected component.
2. Steps to reproduce or a minimal proof of concept.
3. Any suggested remediation.

We aim to acknowledge reports within 48 hours and provide a remediation timeline after triage.

## Security Design Principles
- **Zero-secret architecture:** API keys (such as `GEMINI_API_KEY`) are read only from environment variables and never persisted or logged.
- **Metadata-only AI triage:** `--ai-triage` transmits only sanitised advisory metadata and rule summaries—never raw source code or credential values.
- **Minimal attack surface:** Core scanner relies solely on the Python standard library.
