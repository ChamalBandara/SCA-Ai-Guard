"""Unit tests for dependency manifest parsing."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sca_ai_guard.manifests import discover_dependencies


class TestManifests(unittest.TestCase):
    def test_parse_requirements_pyproject_and_package_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                "# comment\nPyYAML==5.3.1\nrequests>=2.31.0\n-r other.txt\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                '[project]\nname = "demo"\ndependencies = ["fastapi==0.115.0", "pydantic>=2.0"]\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                '{"dependencies": {"express": "4.19.2", "lodash": "^4.17.21"}}\n',
                encoding="utf-8",
            )

            deps = discover_dependencies(root)
            by_name = {d.name: d for d in deps}

            self.assertIn("PyYAML", by_name)
            self.assertTrue(by_name["PyYAML"].pinned)
            self.assertEqual(by_name["PyYAML"].version, "5.3.1")
            self.assertEqual(by_name["PyYAML"].purl, "pkg:pypi/pyyaml@5.3.1")

            self.assertIn("requests", by_name)
            self.assertFalse(by_name["requests"].pinned)

            self.assertIn("fastapi", by_name)
            self.assertTrue(by_name["fastapi"].pinned)

            self.assertIn("express", by_name)
            self.assertEqual(by_name["express"].ecosystem, "npm")
            self.assertTrue(by_name["express"].pinned)

            self.assertIn("lodash", by_name)
            self.assertFalse(by_name["lodash"].pinned)
            self.assertEqual(by_name["lodash"].version, "4.17.21")


if __name__ == "__main__":
    unittest.main()
