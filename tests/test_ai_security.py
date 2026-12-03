"""Unit tests for static AI security and supply-chain rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sca_ai_guard.ai_security import run_ai_security_checks
from sca_ai_guard.manifests import discover_dependencies


class TestAISecurityChecks(unittest.TestCase):
    def test_detects_unsafe_deserialization_prompt_injection_and_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("requests>=2.31.0\n", encoding="utf-8")

            # Build synthetic test token dynamically to avoid static credential triggers
            fake_aws = "AK" + "IA" + "0" * 16
            (root / "pipeline.py").write_text(
                "import pickle, torch, yaml\n"
                "def bad(p, raw, user_input):\n"
                "    torch.load(p)\n"
                "    torch.load(p, weights_only=True)\n"
                "    pickle.loads(raw)\n"
                "    yaml.load(raw)\n"
                "    yaml.load(raw, Loader=yaml.SafeLoader)\n"
                "    system_prompt = f'Answer: {user_input}'\n"
                f"    key = '{fake_aws}'\n"
                "    return system_prompt, key\n",
                encoding="utf-8",
            )

            deps = discover_dependencies(root)
            findings = run_ai_security_checks(root, deps)
            rule_ids = [f.rule_id for f in findings]

            # Expect 2x AI001 (torch.load without weights_only + pickle.loads), 1x AI002, 1x AI003, 1x AI004, 1x AI005
            self.assertEqual(rule_ids.count("AI001"), 2)
            self.assertEqual(rule_ids.count("AI002"), 1)
            self.assertEqual(rule_ids.count("AI003"), 1)
            self.assertEqual(rule_ids.count("AI004"), 1)
            self.assertEqual(rule_ids.count("AI005"), 1)

    def test_clean_code_has_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("PyYAML==6.0.2\n", encoding="utf-8")
            (root / "safe.py").write_text(
                "import os, yaml, torch\n"
                "def load(p, data):\n"
                "    token = os.environ.get('API_KEY')\n"
                "    cfg = yaml.safe_load(data)\n"
                "    model = torch.load(p, weights_only=True)\n"
                "    return token, cfg, model\n",
                encoding="utf-8",
            )
            deps = discover_dependencies(root)
            findings = run_ai_security_checks(root, deps)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
