from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.check_docs import check_repo


class DocumentationConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "scripts").mkdir()
        (self.root / "docs").mkdir()
        (self.root / "scripts" / "aisa_common.py").write_text('REPORT_BASENAME = "aisa-report"\n')
        (self.root / "LICENSE").write_text("Apache License\nVersion 2.0\n")
        (self.root / "README.md").write_text(
            "![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)\n\n"
            "## License\nThis project uses the Apache License 2.0.\n\n"
            "[Guide](docs/guide.md)\n"
        )
        (self.root / "SKILL.md").write_text(
            "---\nname: aisa\n---\nOutputs: aisa-report.md, aisa-report.html, aisa-report.json\n"
        )
        (self.root / "docs" / "guide.md").write_text("# Guide\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_documentation_passes(self):
        self.assertEqual(check_repo(self.root), [])

    def test_repository_fact_regressions_are_detected(self):
        readme = (self.root / "README.md").read_text()
        readme = readme.replace("Apache_2.0", "MIT").replace(
            "Apache License 2.0", "MIT"
        ).replace("[Guide](docs/guide.md)", "[Guide](missing.md)")
        readme += "\nClone: https://github.com/former-owner/aisa-OopsAllBugs.git\n"
        readme += "34 tests are available.\n"
        readme += "Old output: aisa-OopsAllBugs-report.md\n"
        (self.root / "README.md").write_text(readme)
        (self.root / "old-owner.txt").write_text("the" + "cl16")
        errors = check_repo(self.root)
        joined = "\n".join(errors)
        self.assertIn("license badge", joined)
        self.assertIn("License section", joined)
        self.assertIn("broken relative link", joined)
        self.assertIn("hard-coded test counts", joined)
        self.assertIn("non-canonical report filename", joined)
        self.assertIn("obsolete GitHub owner reference", joined)


if __name__ == "__main__":
    unittest.main()
