"""Unit tests for code-legal deterministic scanner."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_PY = ROOT / "scripts" / "scan.py"


class TestCodeLegalScan(unittest.TestCase):
    def test_scan_fixture_detects_missing_license_gpl_dep_and_leads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_test_") as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "package.json").write_text('{"name":"demo","dependencies":{"x":"1.0.0"}}\n', encoding="utf-8")
            (repo / "package-lock.json").write_text(
                json.dumps({"packages": {"node_modules/gplpkg": {"license": "GPL-3.0"}}}),
                encoding="utf-8",
            )
            (repo / "src" / "scraper.py").write_text(
                "from playwright.sync_api import sync_playwright\n"
                "posthog = 'analytics'\n"
                "# CONFIDENTIAL\n",
                encoding="utf-8",
            )
            (repo / "src" / "árvíz.py").write_text("TEXT = 'Árvíztűrő tükörfúrógép'\n", encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            facts_path = Path(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(facts_path.is_file())
            leads_path = facts_path.with_name("leads.txt")
            self.assertTrue(leads_path.is_file())

            facts = json.loads(facts_path.read_text(encoding="utf-8"))
            self.assertEqual(facts["project_files"]["license"], [])
            self.assertEqual(len(facts["dependency_license_risks"]), 1)
            self.assertEqual(facts["dependency_license_risks"][0]["license"], "GPL-3.0")
            rules = {h["rule"] for h in facts["code_hits"]}
            self.assertIn("scraping-tos-risk", rules)
            self.assertIn("telemetry-sdk", rules)
            self.assertIn("confidential-marker", rules)

    def test_scan_nonexistent_path_returns_clean_nonzero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCAN_PY), "/tmp/definitely_missing_code_legal_scope_12345"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("Traceback (most recent call last)", proc.stderr)


if __name__ == "__main__":
    unittest.main()
