"""Unit tests for static Python import reachability."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sca_ai_guard.reachability import check_package_reachability, collect_python_imports


class TestReachability(unittest.TestCase):
    def test_pypi_package_mapping_and_unreachable_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text(
                "import yaml\nfrom bs4 import BeautifulSoup\n",
                encoding="utf-8",
            )

            idx = collect_python_imports(root)

            yaml_hit, yaml_locs = check_package_reachability("PyYAML", "PyPI", idx)
            self.assertTrue(yaml_hit)
            self.assertEqual(yaml_locs, ["service.py:1"])

            bs4_hit, bs4_locs = check_package_reachability("beautifulsoup4", "PyPI", idx)
            self.assertTrue(bs4_hit)
            self.assertEqual(bs4_locs, ["service.py:2"])

            unused_hit, unused_locs = check_package_reachability("urllib3", "PyPI", idx)
            self.assertFalse(unused_hit)
            self.assertEqual(unused_locs, [])

            npm_hit, npm_locs = check_package_reachability("lodash", "npm", idx)
            self.assertIsNone(npm_hit)
            self.assertEqual(npm_locs, [])


if __name__ == "__main__":
    unittest.main()
