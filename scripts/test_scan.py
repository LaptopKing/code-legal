"""Unit tests for code-legal deterministic scanner."""

from __future__ import annotations

import json
import os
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

    def test_false_positive_suppression_and_real_sdk_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_fp_") as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "tests").mkdir()
            (repo / "README.md").write_text("Uses playwright and posthog and CONFIDENTIAL\n", encoding="utf-8")
            (repo / "playwright.config.ts").write_text(
                'import { defineConfig } from "@playwright/test";\n', encoding="utf-8"
            )
            (repo / "tests" / "test_foo.py").write_text(
                "import posthog\nfrom playwright.sync_api import sync_playwright\n", encoding="utf-8"
            )
            (repo / "src" / "math.py").write_text(
                '"""Segment-wise match."""\namplitude = 2\npat = re.compile(r"\\b(posthog)\\b")\n',
                encoding="utf-8",
            )
            (repo / "src" / "app.ts").write_text(
                'import amplitude from "@amplitude/analytics-browser";\n',
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            facts = json.loads(Path(proc.stdout.strip().splitlines()[-1]).read_text(encoding="utf-8"))
            self.assertEqual(len(facts["code_hits"]), 1)
            self.assertEqual(facts["code_hits"][0]["rule"], "telemetry-sdk")
            self.assertTrue(facts["code_hits"][0]["where"].startswith("src/app.ts:"))

    def test_node_modules_fallback_and_go_rust_manifests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_deps_") as tmp:
            repo = Path(tmp)
            (repo / "package.json").write_text(
                '{"name":"bun-app","dependencies":{"gpldep":"^1.0.0"}}\n', encoding="utf-8"
            )
            (repo / "node_modules" / "gpldep").mkdir(parents=True)
            (repo / "node_modules" / "gpldep" / "package.json").write_text(
                '{"name":"gpldep","license":"GPL-3.0"}\n', encoding="utf-8"
            )
            (repo / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")
            (repo / "rust").mkdir()
            (repo / "rust" / "Cargo.toml").write_text('[package]\nname="demo"\nlicense = "MIT"\n', encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            facts = json.loads(Path(proc.stdout.strip().splitlines()[-1]).read_text(encoding="utf-8"))
            self.assertEqual(facts["manifests"]["go.mod"]["module"], "example.com/demo")
            self.assertEqual(facts["manifests"]["go.mod"]["go"], "1.22")
            self.assertIn("rust/Cargo.toml", facts["manifests"])
            self.assertEqual(len(facts["dependency_license_risks"]), 1)
            self.assertEqual(facts["dependency_license_risks"][0]["source"], "node_modules")
            self.assertEqual(facts["dependency_license_risks"][0]["package"], "gpldep")

    def test_webapp_privacy_routes_and_missing_privacy_gap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_web_") as tmp:
            repo = Path(tmp)
            (repo / "src" / "app" / "privacy").mkdir(parents=True)
            (repo / "src" / "app" / "terms").mkdir(parents=True)
            (repo / "src" / "app" / "privacy" / "page.tsx").write_text("export default function P(){return null}\n", encoding="utf-8")
            (repo / "src" / "app" / "terms" / "page.tsx").write_text("export default function T(){return null}\n", encoding="utf-8")
            (repo / "package.json").write_text('{"name":"web","dependencies":{"next":"15.0.0"}}\n', encoding="utf-8")

            proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            facts = json.loads(Path(proc.stdout.strip().splitlines()[-1]).read_text(encoding="utf-8"))
            self.assertIn("src/app/privacy/page.tsx", facts["project_files"]["privacy"])
            self.assertIn("src/app/terms/page.tsx", facts["project_files"]["terms"])
            self.assertEqual([h for h in facts["code_hits"] if h["rule"] == "missing-privacy-policy"], [])

        with tempfile.TemporaryDirectory(prefix="code_legal_gap_") as tmp2:
            repo2 = Path(tmp2)
            (repo2 / "landing").mkdir()
            (repo2 / "landing" / "index.html").write_text(
                '<form><input type="email" name="email"></form>\n', encoding="utf-8"
            )
            proc2 = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo2)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            facts2 = json.loads(Path(proc2.stdout.strip().splitlines()[-1]).read_text(encoding="utf-8"))
            gaps = [h for h in facts2["code_hits"] if h["rule"] == "missing-privacy-policy"]
            self.assertEqual(len(gaps), 1)
            self.assertEqual(gaps[0]["where"], "landing/index.html")

    def test_demo_mode_runs_cleanly_and_renders_dashboard(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCAN_PY), "--demo", "--no-color"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertNotIn("\x1b[", out)
        self.assertIn("CODE-LEGAL", out)
        self.assertIn("GPL-3.0", out)
        self.assertIn("missing-privacy-policy", out)
        self.assertIn("telemetry-sdk", out)
        self.assertIn("scraping-tos-risk", out)
        self.assertIn("confidential-marker", out)
        self.assertIn("VERDICT", out)

    def test_summary_and_json_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_cli_") as tmp:
            repo = Path(tmp)
            (repo / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (repo / "app.py").write_text("import posthog\n", encoding="utf-8")

            sum_proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--summary", "--no-color"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(sum_proc.returncode, 0, sum_proc.stderr)
            self.assertIn("CODE-LEGAL", sum_proc.stdout)
            self.assertIn("OK (LICENSE)", sum_proc.stdout)
            self.assertIn("telemetry-sdk", sum_proc.stdout)

            json_proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(json_proc.returncode, 0, json_proc.stderr)
            parsed = json.loads(json_proc.stdout)
            self.assertEqual(parsed["files_scanned"], 1)
            self.assertEqual(parsed["project_files"]["license"], ["LICENSE"])

    def test_fail_on_thresholds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_gate_") as tmp:
            repo = Path(tmp)
            (repo / "LICENSE").write_text("MIT\n", encoding="utf-8")
            (repo / "clean.py").write_text("print('hello')\n", encoding="utf-8")

            clean_med = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--fail-on", "med"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(clean_med.returncode, 0, clean_med.stderr)

            (repo / "track.py").write_text("import posthog\n", encoding="utf-8")
            med_only_high = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--fail-on", "high"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(med_only_high.returncode, 0, med_only_high.stderr)

            med_fails_med = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--fail-on", "med"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(med_fails_med.returncode, 2)
            self.assertIn("code-legal gate failed", med_fails_med.stderr)

            (repo / "secret.py").write_text("# CONFIDENTIAL\n", encoding="utf-8")
            high_fails_high = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--fail-on", "high"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(high_fails_high.returncode, 2)
            self.assertIn("code-legal gate failed", high_fails_high.stderr)

    def test_malformed_json_path_traversal_and_symlink_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_sec_") as tmp:
            base = Path(tmp)
            bad_repo = base / "bad_json"
            bad_repo.mkdir()
            (bad_repo / "package.json").write_text("[]\n", encoding="utf-8")
            (bad_repo / "package-lock.json").write_text("[]\n", encoding="utf-8")

            proc1 = subprocess.run(
                [sys.executable, str(SCAN_PY), str(bad_repo), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc1.returncode, 0, proc1.stderr)
            data1 = json.loads(proc1.stdout)
            self.assertEqual(data1["manifests"]["package.json"], {"error": "unparseable"})
            self.assertEqual(data1["dependency_license_risks"], [])

            outside = base / "outside"
            outside.mkdir()
            (outside / "package.json").write_text('{"name":"outside","license":"GPL-3.0"}\n', encoding="utf-8")
            outside_py = base / "outside_secret.py"
            outside_py.write_text('posthog.capture("user-1", "ev")\n', encoding="utf-8")

            sec_repo = base / "sec_repo"
            (sec_repo / "node_modules").mkdir(parents=True)
            (sec_repo / "src").mkdir()
            (sec_repo / "package.json").write_text(
                '{"name":"sec","dependencies":{"../../outside":"1.0.0"}}\n',
                encoding="utf-8",
            )
            (sec_repo / "src" / "leak.py").symlink_to(outside_py)

            proc2 = subprocess.run(
                [sys.executable, str(SCAN_PY), str(sec_repo), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            data2 = json.loads(proc2.stdout)
            self.assertEqual(data2["dependency_license_risks"], [])
            self.assertFalse(any("leak.py" in h["where"] for h in data2["code_hits"]))

    def test_inline_ignore_comments_suppress_findings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_ignore_") as tmp:
            repo = Path(tmp)
            (repo / "src").mkdir()
            (repo / "src" / "suppressed.py").write_text(
                "import posthog  # code-legal-ignore\n"
                "from playwright.sync_api import sync_playwright  # code-legal-ignore\n"
                "# CONFIDENTIAL  # code-legal-ignore\n"
                "posthog.capture('user-1', 'ev')\n",
                encoding="utf-8",
            )
            (repo / "src" / "suppressed.ts").write_text(
                "document.cookie = 'a=1'; // code-legal-ignore\n"
                "import amplitude from '@amplitude/analytics-browser'; /* code-legal-ignore */\n"
                "set_cookie('b', '2'); posthog.capture('x'); // code-legal-ignore: telemetry-sdk\n"
                "document.cookie = 'c=3';\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--json"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            facts = json.loads(proc.stdout)
            hits = facts["code_hits"]
            where_rule = {(h["where"], h["rule"]) for h in hits}
            self.assertEqual(
                where_rule,
                {
                    ("src/suppressed.py:4", "telemetry-sdk"),
                    ("src/suppressed.ts:3", "cookie-or-tracking"),
                    ("src/suppressed.ts:4", "cookie-or-tracking"),
                },
            )

    def test_symlinked_manifests_outside_root_ignored_and_unwritable_home_stdout_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="code_legal_sym_") as tmp:
            base = Path(tmp)
            outside = base / "outside"
            outside.mkdir()
            (outside / "package.json").write_text(
                json.dumps({"license": "GPL-3.0", "dependencies": {"react": "18.0.0"}}),
                encoding="utf-8",
            )
            (outside / "package-lock.json").write_text(
                json.dumps({"packages": {"node_modules/bad": {"license": "AGPL-3.0"}}}),
                encoding="utf-8",
            )
            (outside / "index.html").write_text(
                '<form><input type="email" /></form>',
                encoding="utf-8",
            )

            repo = base / "repo"
            repo.mkdir()
            (repo / "package.json").symlink_to(outside / "package.json")
            (repo / "package-lock.json").symlink_to(outside / "package-lock.json")
            (repo / "index.html").symlink_to(outside / "index.html")
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")

            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/proc/nonexistent"}
            json_proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--json"],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(json_proc.returncode, 0, json_proc.stderr)
            facts = json.loads(json_proc.stdout)
            self.assertNotIn("package.json", facts["manifests"])
            self.assertEqual(facts["dependency_license_risks"], [])
            self.assertEqual(facts["code_hits"], [])

            sum_proc = subprocess.run(
                [sys.executable, str(SCAN_PY), str(repo), "--summary", "--no-color"],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
            self.assertEqual(sum_proc.returncode, 0, sum_proc.stderr)
            self.assertIn("VERDICT", sum_proc.stdout)


if __name__ == "__main__":
    unittest.main()
