import re
import unittest
from pathlib import Path

import otscert


ROOT = Path(__file__).resolve().parents[1]


class PublicTreeTest(unittest.TestCase):
    def test_versions_agree(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(re.search(r'(?m)^version = "([^"]+)"$', pyproject).group(1), "0.1.0")
        self.assertEqual(otscert.__version__, "0.1.0")
        self.assertIn("## 0.1.0", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_package_has_only_the_community_modules(self):
        packages = re.search(r"(?m)^packages = (\[.*\])$", (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(packages.group(1), '["round4", "otscert"]')
        modules = {
            "otscert": {"__init__", "__main__", "cli", "core", "files", "material", "wallet"},
            "round4": {"__init__", "benchmark", "flat", "levels", "tree", "tree_codec"},
        }
        for package, expected in modules.items():
            found = {p.stem for p in (ROOT / package).iterdir() if p.name != "__pycache__"}
            self.assertEqual(found, expected, package)
            self.assertEqual([p for p in (ROOT / package).iterdir() if p.is_dir() and p.name != "__pycache__"], [])

    def test_only_the_cli_is_installed(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        scripts = pyproject.split("[project.scripts]", 1)[1].split("[", 1)[0]
        self.assertEqual(scripts.strip().splitlines(), ['ots-cert = "otscert.cli:main"'])

    def test_license_is_apache_2(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("Apache License", text)
        self.assertIn("Version 2.0, January 2004", text)


if __name__ == "__main__":
    unittest.main()
