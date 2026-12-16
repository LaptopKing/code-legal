#!/usr/bin/env python3
"""Deterministic legal, licensing, privacy, and compliance scanner."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    "target",
    ".cache",
    "coverage",
    ".agents",
    "vendor",
    "third_party",
    "test-artifacts",
    "scratch",
}

CODE_EXTS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".vue",
    ".go",
    ".rs",
    ".java",
    ".rb",
    ".php",
    ".sh",
    ".html",
}

TEST_DIR_NAMES = {"tests", "__tests__", "test", "e2e", "fixtures", "__fixtures__"}
RUNTIME_ONLY_RULES = {"telemetry-sdk", "cookie-or-tracking", "scraping-tos-risk", "robots-bypass-hint"}
WEBAPP_FRAMEWORK_DEPS = {"next", "react", "vue", "svelte", "nuxt", "astro"}

MAX_FILE_BYTES = 512 * 1024

PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "telemetry-sdk",
        "med",
        "Analytics/telemetry SDK detected — verify user consent & privacy policy disclosure",
        re.compile(
            r"(?:@sentry/|@amplitude/|@segment/|\b(?:posthog|mixpanel|gtag|google-analytics|hotjar|sentry\.init|amplitude-js|amplitude\.init|amplitude\.track|analytics-node|segment\.com/analytics)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "cookie-or-tracking",
        "med",
        "Cookie/tracking storage usage — verify GDPR/ePrivacy consent if user-facing",
        re.compile(r"\b(document\.cookie|set_cookie|setCookie|cookie-parser|cookies\(\))\b"),
    ),
    (
        "scraping-tos-risk",
        "med",
        "Web scraping/automation library — verify target site ToS & robots.txt compliance",
        re.compile(r"\b(puppeteer|playwright|scrapy|BeautifulSoup|bs4|cheerio)\b"),
    ),
    (
        "robots-bypass-hint",
        "high",
        "Potential robots.txt or User-Agent override — verify legal/ToS compliance",
        re.compile(r"(ROBOTSTXT_OBEY\s*=\s*False|ignore_robots|bypass.*robots)", re.IGNORECASE),
    ),
    (
        "confidential-marker",
        "high",
        "Confidentiality/proprietary header found — verify safe to distribute/commit",
        re.compile(r"\b(CONFIDENTIAL|DO NOT DISTRIBUTE|STRICTLY PRIVATE)\b"),
    ),
    (
        "noncommercial-license-ref",
        "high",
        "Non-commercial or restrictive license reference (CC-BY-NC / SSPL / RAIL / BSL)",
        re.compile(r"\b(CC-BY-NC|SSPL|OpenRAIL|Business Source License|BSL-1\.1)\b", re.IGNORECASE),
    ),
]

RISKY_DEP_LICENSES = re.compile(
    r"\b(AGPL|GPL-?[23]|GPLv[23]|SSPL|CC-BY-NC|BUSL|BSL|RAIL|WTFPL)\b",
    re.IGNORECASE,
)


def detect_project_files(root: Path) -> dict[str, list[str]]:
    """Check for standard legal, license, and policy files at repo root."""
    found: dict[str, list[str]] = {
        "license": [],
        "notice": [],
        "privacy": [],
        "terms": [],
    }
    try:
        entries = [p.name for p in root.iterdir() if p.is_file()]
    except OSError:
        return found

    for name in entries:
        upper = name.upper()
        if upper.startswith(("LICENSE", "LICENCE", "COPYING")):
            found["license"].append(name)
        elif "NOTICE" in upper or "ATTRIBUTION" in upper:
            found["notice"].append(name)
        elif "PRIVACY" in upper:
            found["privacy"].append(name)
        elif upper.startswith(("TERMS", "TOS")):
            found["terms"].append(name)

    policy_candidates = {
        "privacy": (
            "docs/PRIVACY.md",
            "src/app/privacy/page.tsx",
            "src/app/privacy/page.jsx",
            "src/app/privacy/page.ts",
            "src/app/privacy/page.js",
            "app/privacy/page.tsx",
            "app/privacy/page.jsx",
            "pages/privacy.tsx",
            "pages/privacy.jsx",
            "pages/privacy.js",
            "public/privacy.html",
        ),
        "terms": (
            "docs/TERMS.md",
            "src/app/terms/page.tsx",
            "src/app/terms/page.jsx",
            "src/app/terms/page.ts",
            "src/app/terms/page.js",
            "app/terms/page.tsx",
            "app/terms/page.jsx",
            "pages/terms.tsx",
            "pages/terms.jsx",
            "pages/terms.js",
            "public/terms.html",
        ),
    }
    for key, rel_paths in policy_candidates.items():
        for rel in rel_paths:
            if (root / rel).is_file() and rel not in found[key]:
                found[key].append(rel)

    return found


def check_manifests(root: Path) -> dict[str, object]:
    """Inspect package.json, pyproject.toml, and Cargo.toml for license metadata."""
    manifests: dict[str, object] = {}

    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            manifests["package.json"] = {
                "license": data.get("license"),
                "private": data.get("private", False),
                "has_dependencies": bool(data.get("dependencies")),
            }
        except (OSError, json.JSONDecodeError):
            manifests["package.json"] = {"error": "unparseable"}

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            text = pyproject.read_text(encoding="utf-8", errors="replace")
            lic_match = re.search(r'^\s*license\s*=\s*(.+)$', text, re.MULTILINE)
            manifests["pyproject.toml"] = {
                "license": lic_match.group(1).strip() if lic_match else None,
            }
        except OSError:
            manifests["pyproject.toml"] = {"error": "unreadable"}

    cargo = root / "Cargo.toml"
    cargo_rel = "Cargo.toml"
    if not cargo.is_file() and (root / "rust" / "Cargo.toml").is_file():
        cargo = root / "rust" / "Cargo.toml"
        cargo_rel = "rust/Cargo.toml"
    if cargo.is_file():
        try:
            text = cargo.read_text(encoding="utf-8", errors="replace")
            lic_match = re.search(r'^\s*license(?:-file)?\s*=\s*(.+)$', text, re.MULTILINE)
            manifests[cargo_rel] = {
                "license": lic_match.group(1).strip() if lic_match else None,
            }
        except OSError:
            manifests[cargo_rel] = {"error": "unreadable"}

    go_mod = root / "go.mod"
    if go_mod.is_file():
        try:
            text = go_mod.read_text(encoding="utf-8", errors="replace")
            mod_match = re.search(r"^\s*module\s+(\S+)", text, re.MULTILINE)
            go_ver_match = re.search(r"^\s*go\s+(\S+)", text, re.MULTILINE)
            manifests["go.mod"] = {
                "module": mod_match.group(1) if mod_match else None,
                "go": go_ver_match.group(1) if go_ver_match else None,
            }
        except OSError:
            manifests["go.mod"] = {"error": "unreadable"}

    return manifests


def check_dependency_licenses(root: Path) -> list[dict[str, str]]:
    """Check installed license tools or lockfiles for risky dependency licenses."""
    findings: list[dict[str, str]] = []

    pkg_lock = root / "package-lock.json"
    if pkg_lock.is_file() and pkg_lock.stat().st_size < 10 * 1024 * 1024:
        try:
            data = json.loads(pkg_lock.read_text(encoding="utf-8", errors="replace"))
            packages = data.get("packages", {})
            for pkg_path, info in packages.items():
                if not isinstance(info, dict):
                    continue
                lic = str(info.get("license", ""))
                if lic and RISKY_DEP_LICENSES.search(lic):
                    findings.append(
                        {
                            "source": "package-lock.json",
                            "package": pkg_path or "(root)",
                            "license": lic,
                        }
                    )
        except (OSError, json.JSONDecodeError):
            pass

    if (root / "pyproject.toml").is_file() and shutil.which("pip-licenses"):
        try:
            res = subprocess.run(
                ["pip-licenses", "--format=json"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                for item in json.loads(res.stdout):
                    lic = str(item.get("License", ""))
                    if RISKY_DEP_LICENSES.search(lic):
                        findings.append(
                            {
                                "source": "pip-licenses",
                                "package": str(item.get("Name", "")),
                                "license": lic,
                            }
                        )
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass

    pkg_json = root / "package.json"
    node_modules = root / "node_modules"
    if pkg_json.is_file() and node_modules.is_dir() and not pkg_lock.is_file():
        try:
            pkg_data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            direct_deps: list[str] = []
            for section in ("dependencies", "optionalDependencies"):
                sec_val = pkg_data.get(section)
                if isinstance(sec_val, dict):
                    direct_deps.extend(sec_val.keys())
            for dep_name in direct_deps:
                dep_pkg = node_modules / dep_name / "package.json"
                if not dep_pkg.is_file():
                    continue
                try:
                    dep_info = json.loads(dep_pkg.read_text(encoding="utf-8", errors="replace"))
                    lic = str(dep_info.get("license", ""))
                    if lic and RISKY_DEP_LICENSES.search(lic):
                        findings.append(
                            {
                                "source": "node_modules",
                                "package": dep_name,
                                "license": lic,
                            }
                        )
                except (OSError, json.JSONDecodeError):
                    continue
        except (OSError, json.JSONDecodeError):
            pass

    cargo_dir = root if (root / "Cargo.toml").is_file() else (root / "rust" if (root / "rust" / "Cargo.toml").is_file() else None)
    if cargo_dir is not None and shutil.which("cargo-license"):
        try:
            res = subprocess.run(
                ["cargo-license", "--json"],
                cwd=str(cargo_dir),
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                for item in json.loads(res.stdout):
                    lic = str(item.get("license", ""))
                    if RISKY_DEP_LICENSES.search(lic):
                        findings.append(
                            {
                                "source": "cargo-license",
                                "package": str(item.get("name", "")),
                                "license": lic,
                            }
                        )
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            pass

    return findings[:50]


def _is_test_or_fixture_path(rel_path: Path) -> bool:
    """Return True for test directories, test files, and Playwright config files."""
    if any(part.lower() in TEST_DIR_NAMES for part in rel_path.parts[:-1]):
        return True
    name = rel_path.name.lower()
    if name.startswith("test_") or name.endswith("_test.py") or name.startswith("playwright.config."):
        return True
    return ".test." in name or ".spec." in name


def _should_skip_line_for_rule(rule_id: str, line: str) -> bool:
    """Suppress noisy regex definitions, comments, test runners, and cookie-clearing lines."""
    stripped = line.strip()
    if "re.compile(" in line:
        return True
    if rule_id in RUNTIME_ONLY_RULES:
        if stripped.startswith(("#", "//", "/*", "*", '"""', "'''")):
            return True
        if rule_id == "scraping-tos-risk" and (
            "@playwright/test" in line or "ms-playwright" in line or "chrome-linux64" in line
        ):
            return True
        if rule_id == "cookie-or-tracking" and (
            "max-age=0" in line.lower() or "expires=thu, 01 jan 1970" in line.lower()
        ):
            return True
    return False


def check_webapp_privacy_gap(
    root: Path,
    project_files: dict[str, list[str]],
) -> list[dict[str, object]]:
    """Flag user-facing web apps or email-collecting forms that lack a privacy policy."""
    if project_files.get("privacy"):
        return []

    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            deps = data.get("dependencies")
            if isinstance(deps, dict) and any(k in WEBAPP_FRAMEWORK_DEPS for k in deps):
                return [
                    {
                        "rule": "missing-privacy-policy",
                        "sev": "med",
                        "where": "package.json",
                        "message": "User-facing web app or email-collecting form detected without a privacy policy file or /privacy route",
                        "excerpt": "Frontend framework dependency detected; privacy: MISSING",
                    }
                ]
        except (OSError, json.JSONDecodeError):
            pass

    for rel in ("landing/index.html", "index.html"):
        candidate = root / rel
        if candidate.is_file():
            try:
                html = candidate.read_text(encoding="utf-8", errors="replace").lower()
                if "<form" in html and 'type="email"' in html:
                    return [
                        {
                            "rule": "missing-privacy-policy",
                            "sev": "med",
                            "where": rel,
                            "message": "User-facing web app or email-collecting form detected without a privacy policy file or /privacy route",
                            "excerpt": "Email/form collection detected; privacy: MISSING",
                        }
                    ]
            except OSError:
                continue

    return []


_ANY_PATTERN = re.compile("|".join(f"(?:{p.pattern})" for _, _, _, p in PATTERNS), re.IGNORECASE)


def scan_source_files(root: Path) -> tuple[int, list[dict[str, object]]]:
    """Walk source files and collect pattern-based legal/compliance leads."""
    scanned = 0
    hits: list[dict[str, object]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() not in CODE_EXTS:
                continue
            rel_path = fpath.relative_to(root)
            if _is_test_or_fixture_path(rel_path):
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

            scanned += 1
            if not _ANY_PATTERN.search(text):
                continue
            rel = str(rel_path)
            for idx, line in enumerate(text.splitlines(), start=1):
                for rule_id, sev, msg, pat in PATTERNS:
                    if pat.search(line) and not _should_skip_line_for_rule(rule_id, line):
                        hits.append(
                            {
                                "rule": rule_id,
                                "sev": sev,
                                "where": f"{rel}:{idx}",
                                "message": msg,
                                "excerpt": line.strip()[:140],
                            }
                        )
                        if len(hits) >= 200:
                            return scanned, hits

    return scanned, hits


def build_leads_text(facts: dict[str, object]) -> str:
    """Format concise human/agent-readable leads.txt."""
    lines: list[str] = []
    lines.append(f"SCOPE: {facts['scope']}")
    lines.append(f"FILES SCANNED: {facts['files_scanned']}")
    lines.append("")

    pfiles = facts["project_files"]
    lines.append("== PROJECT LEGAL FILES ==")
    for key, vals in pfiles.items():
        status = ", ".join(vals) if vals else "MISSING"
        lines.append(f"  {key}: {status}")
    lines.append("")

    lines.append("== MANIFESTS ==")
    for name, info in facts["manifests"].items():
        lines.append(f"  {name}: {json.dumps(info)}")
    lines.append("")

    dep_risks = facts["dependency_license_risks"]
    lines.append(f"== RISKY DEPENDENCY LICENSES ({len(dep_risks)}) ==")
    for item in dep_risks[:25]:
        lines.append(f"  [{item['source']}] {item['package']} -> {item['license']}")
    lines.append("")

    hits = facts["code_hits"]
    lines.append(f"== CODE LEADS ({len(hits)}) ==")
    for idx, hit in enumerate(hits, start=1):
        lines.append(
            f"L{idx} [{hit['sev']}] {hit['rule']} @ {hit['where']} :: {hit['message']}"
        )
        lines.append(f"    {hit['excerpt']}")

    return "\n".join(lines) + "\n"


def main() -> int:
    scope_arg = sys.argv[1] if len(sys.argv) > 1 else "."
    root = Path(scope_arg).expanduser().resolve()
    if not root.is_dir():
        print(f"Error: directory not found: {root}", file=sys.stderr)
        return 1

    scope_hash = hashlib.sha1(str(root).encode("utf-8")).hexdigest()[:10]
    cache_dir = Path.home() / ".cache" / "code-legal" / f"{root.name}-{scope_hash}"
    cache_dir.mkdir(parents=True, exist_ok=True)

    project_files = detect_project_files(root)
    manifests = check_manifests(root)
    dep_risks = check_dependency_licenses(root)
    files_scanned, code_hits = scan_source_files(root)
    code_hits.extend(check_webapp_privacy_gap(root, project_files))

    facts: dict[str, object] = {
        "scope": str(root),
        "files_scanned": files_scanned,
        "project_files": project_files,
        "manifests": manifests,
        "dependency_license_risks": dep_risks,
        "code_hits": code_hits,
    }

    facts_path = cache_dir / "facts.json"
    leads_path = cache_dir / "leads.txt"
    facts_path.write_text(json.dumps(facts, indent=2), encoding="utf-8")
    leads_path.write_text(build_leads_text(facts), encoding="utf-8")

    print(str(facts_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
