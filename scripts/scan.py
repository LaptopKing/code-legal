#!/usr/bin/env python3
"""Deterministic legal, licensing, privacy, and compliance scanner."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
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


def _is_safe_file(path: Path, root: Path) -> bool:
    """Return True only if path is a regular non-symlink file resolving inside root."""
    if path.is_symlink() or not path.is_file():
        return False
    try:
        return path.resolve().is_relative_to(root.resolve())
    except OSError:
        return False


def detect_project_files(root: Path) -> dict[str, list[str]]:
    """Check for standard legal, license, and policy files at repo root."""
    found: dict[str, list[str]] = {
        "license": [],
        "notice": [],
        "privacy": [],
        "terms": [],
    }
    try:
        entries = [p.name for p in root.iterdir() if _is_safe_file(p, root)]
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
            if _is_safe_file(root / rel, root) and rel not in found[key]:
                found[key].append(rel)

    return found


def check_manifests(root: Path) -> dict[str, object]:
    """Inspect package.json, pyproject.toml, and Cargo.toml for license metadata."""
    manifests: dict[str, object] = {}

    pkg_json = root / "package.json"
    if _is_safe_file(pkg_json, root):
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                manifests["package.json"] = {
                    "license": data.get("license"),
                    "private": data.get("private", False),
                    "has_dependencies": bool(data.get("dependencies")),
                }
            else:
                manifests["package.json"] = {"error": "unparseable"}
        except (OSError, json.JSONDecodeError):
            manifests["package.json"] = {"error": "unparseable"}

    pyproject = root / "pyproject.toml"
    if _is_safe_file(pyproject, root):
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
    if not _is_safe_file(cargo, root) and _is_safe_file(root / "rust" / "Cargo.toml", root):
        cargo = root / "rust" / "Cargo.toml"
        cargo_rel = "rust/Cargo.toml"
    if _is_safe_file(cargo, root):
        try:
            text = cargo.read_text(encoding="utf-8", errors="replace")
            lic_match = re.search(r'^\s*license(?:-file)?\s*=\s*(.+)$', text, re.MULTILINE)
            manifests[cargo_rel] = {
                "license": lic_match.group(1).strip() if lic_match else None,
            }
        except OSError:
            manifests[cargo_rel] = {"error": "unreadable"}

    go_mod = root / "go.mod"
    if _is_safe_file(go_mod, root):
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
    if _is_safe_file(pkg_lock, root) and pkg_lock.stat().st_size < 10 * 1024 * 1024:
        try:
            data = json.loads(pkg_lock.read_text(encoding="utf-8", errors="replace"))
            packages = data.get("packages", {}) if isinstance(data, dict) else {}
            if isinstance(packages, dict):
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

    if _is_safe_file(root / "pyproject.toml", root) and shutil.which("pip-licenses"):
        try:
            res = subprocess.run(
                ["pip-licenses", "--format=json"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode == 0:
                items = json.loads(res.stdout)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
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
    if _is_safe_file(pkg_json, root) and node_modules.is_dir() and not _is_safe_file(pkg_lock, root):
        try:
            pkg_data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            direct_deps: list[str] = []
            if isinstance(pkg_data, dict):
                for section in ("dependencies", "optionalDependencies"):
                    sec_val = pkg_data.get(section)
                    if isinstance(sec_val, dict):
                        direct_deps.extend(sec_val.keys())
            node_modules_root = node_modules.resolve()
            for dep_name in direct_deps:
                if not isinstance(dep_name, str):
                    continue
                dep_pkg = node_modules / dep_name / "package.json"
                if dep_pkg.is_symlink() or not dep_pkg.is_file():
                    continue
                try:
                    if not dep_pkg.resolve().is_relative_to(node_modules_root):
                        continue
                    dep_info = json.loads(dep_pkg.read_text(encoding="utf-8", errors="replace"))
                    if not isinstance(dep_info, dict):
                        continue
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

    cargo_dir = (
        root
        if _is_safe_file(root / "Cargo.toml", root)
        else (root / "rust" if _is_safe_file(root / "rust" / "Cargo.toml", root) else None)
    )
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
                items = json.loads(res.stdout)
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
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
    if _is_safe_file(pkg_json, root):
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            deps = data.get("dependencies") if isinstance(data, dict) else None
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
        if _is_safe_file(candidate, root):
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


_IGNORE_COMMENT_RE = re.compile(
    r"(?:#|//|/\*|<!--)\s*code-legal-ignore(?:\s*:\s*([a-z0-9_-]+(?:\s*,\s*[a-z0-9_-]+)*))?(?:\s|$|\*/|-->)",
    re.IGNORECASE,
)


def _parse_inline_ignore(line: str) -> tuple[bool, set[str]]:
    """Return (ignore_all, ignored_rule_ids) for inline code-legal-ignore comments."""
    if "code-legal-ignore" not in line.lower():
        return False, set()
    m = _IGNORE_COMMENT_RE.search(line)
    if not m:
        return False, set()
    raw_rules = m.group(1)
    if not raw_rules:
        return True, set()
    return False, {r.strip().lower() for r in raw_rules.split(",") if r.strip()}


_ANY_PATTERN = re.compile("|".join(f"(?:{p.pattern})" for _, _, _, p in PATTERNS), re.IGNORECASE)


def scan_source_files(root: Path) -> tuple[int, list[dict[str, object]]]:
    """Walk source files and collect pattern-based legal/compliance leads."""
    scanned = 0
    hits: list[dict[str, object]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or fpath.suffix.lower() not in CODE_EXTS:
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
                ignore_all, ignored_rules = _parse_inline_ignore(line)
                if ignore_all:
                    continue
                for rule_id, sev, msg, pat in PATTERNS:
                    if rule_id in ignored_rules:
                        continue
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


def scan_directory(root: Path) -> dict[str, object]:
    """Run all deterministic legal/compliance checks on root and return facts."""
    project_files = detect_project_files(root)
    manifests = check_manifests(root)
    dep_risks = check_dependency_licenses(root)
    files_scanned, code_hits = scan_source_files(root)
    code_hits.extend(check_webapp_privacy_gap(root, project_files))
    return {
        "scope": str(root),
        "files_scanned": files_scanned,
        "project_files": project_files,
        "manifests": manifests,
        "dependency_license_risks": dep_risks,
        "code_hits": code_hits,
    }


def build_demo_repo(root: Path) -> None:
    """Populate a realistic sample repo so --demo works with zero setup."""
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "acme-saas",
                "version": "0.1.0",
                "dependencies": {"next": "15.1.0", "posthog-js": "^1.180.0"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "package-lock.json").write_text(
        json.dumps(
            {
                "packages": {
                    "node_modules/gpl-pdf-kit": {"license": "GPL-3.0"},
                    "node_modules/mit-util": {"license": "MIT"},
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (root / "src" / "analytics.ts").write_text(
        'import posthog from "posthog-js";\n'
        'export function trackSignup(userId: string) {\n'
        '  document.cookie = "session=1; path=/";\n'
        '  posthog.capture("signup", { userId });\n'
        '}\n',
        encoding="utf-8",
    )
    (root / "src" / "scraper.py").write_text(
        "# CONFIDENTIAL - internal prototype\n"
        "from playwright.sync_api import sync_playwright\n"
        "def fetch_prices(url: str) -> None:\n"
        "    pass\n",
        encoding="utf-8",
    )


def format_summary(facts: dict[str, object], use_color: bool = False) -> str:
    """Format a scannable, structured terminal dashboard for human/CI output."""
    bold = "\x1b[1m" if use_color else ""
    dim = "\x1b[2m" if use_color else ""
    red = "\x1b[31m" if use_color else ""
    yellow = "\x1b[33m" if use_color else ""
    green = "\x1b[32m" if use_color else ""
    cyan = "\x1b[36m" if use_color else ""
    reset = "\x1b[0m" if use_color else ""

    rule = "─" * 78
    scope_name = Path(str(facts["scope"])).name or str(facts["scope"])
    lines: list[str] = [
        f"{bold}{cyan}CODE-LEGAL{reset} · {scope_name} · {facts['files_scanned']} files scanned",
        rule,
    ]

    pfiles: dict[str, list[str]] = facts["project_files"]  # type: ignore[assignment]
    lines.append(f"{bold}LEGAL FILES{reset}")
    for key in ("license", "notice", "privacy", "terms"):
        vals = pfiles.get(key, [])
        if vals:
            status = f"{green}OK{reset} ({', '.join(vals)})"
        else:
            status = f"{yellow}MISSING{reset}"
        lines.append(f"  {key:<8} {status}")

    manifests: dict[str, object] = facts["manifests"]  # type: ignore[assignment]
    lines.append("")
    lines.append(f"{bold}MANIFESTS{reset}")
    if manifests:
        for name, info in manifests.items():
            lines.append(f"  {name}: {json.dumps(info)}")
    else:
        lines.append(f"  {dim}(none detected){reset}")

    dep_risks: list[dict[str, str]] = facts["dependency_license_risks"]  # type: ignore[assignment]
    lines.append("")
    lines.append(f"{bold}RISKY DEPENDENCY LICENSES ({len(dep_risks)}){reset}")
    if dep_risks:
        for item in dep_risks[:20]:
            lines.append(
                f"  {red}[HIGH]{reset} [{item['source']}] {item['package']} -> {item['license']}"
            )
        if len(dep_risks) > 20:
            lines.append(f"  {dim}+{len(dep_risks) - 20} more{reset}")
    else:
        lines.append(f"  {green}none{reset}")

    hits: list[dict[str, str]] = facts["code_hits"]  # type: ignore[assignment]
    sorted_hits = sorted(hits, key=lambda h: (0 if h.get("sev") == "high" else 1, str(h.get("where", ""))))
    lines.append("")
    lines.append(f"{bold}CODE & COMPLIANCE LEADS ({len(sorted_hits)}){reset}")
    if sorted_hits:
        for idx, hit in enumerate(sorted_hits[:30], start=1):
            sev = str(hit.get("sev", "med")).upper()
            sev_color = red if sev == "HIGH" else yellow
            lines.append(
                f"  {idx:>2}. {sev_color}[{sev}]{reset} {hit['rule']} @ {hit['where']}"
            )
            lines.append(f"      {hit['message']}")
            lines.append(f"      {dim}{hit['excerpt']}{reset}")
        if len(sorted_hits) > 30:
            lines.append(f"  {dim}+{len(sorted_hits) - 30} more{reset}")
    else:
        lines.append(f"  {green}none{reset}")

    high_hits = sum(1 for h in hits if h.get("sev") == "high")
    med_hits = sum(1 for h in hits if h.get("sev") == "med")
    if high_hits > 0 or len(dep_risks) > 0:
        verdict = f"{red}FAIL{reset}"
    elif med_hits > 0:
        verdict = f"{yellow}REVIEW{reset}"
    else:
        verdict = f"{green}PASS{reset}"

    lines.append(rule)
    lines.append(
        f"{bold}VERDICT{reset}  {verdict} · {high_hits} high · {len(dep_risks)} risky deps · {med_hits} med"
    )
    return "\n".join(lines) + "\n"


def evaluate_fail_on(facts: dict[str, object], threshold: str | None) -> tuple[bool, str]:
    """Return (failed, message) when findings meet or exceed --fail-on threshold."""
    if threshold is None:
        return False, ""
    hits: list[dict[str, str]] = facts["code_hits"]  # type: ignore[assignment]
    high_hits = sum(1 for h in hits if h.get("sev") == "high")
    med_hits = sum(1 for h in hits if h.get("sev") == "med")
    risky_deps = len(facts["dependency_license_risks"])  # type: ignore[arg-type]

    if threshold == "high":
        failed = high_hits > 0 or risky_deps > 0
    else:
        failed = high_hits > 0 or risky_deps > 0 or med_hits > 0

    msg = (
        f"code-legal gate failed (--fail-on {threshold}): "
        f"{high_hits} high, {risky_deps} risky deps, {med_hits} med"
    )
    return failed, msg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic legal, licensing, privacy, and compliance scanner."
    )
    parser.add_argument("scope", nargs="?", default=".", help="directory to scan (default: .)")
    parser.add_argument(
        "-s",
        "--summary",
        action="store_true",
        help="print a formatted compliance dashboard to stdout",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="run a zero-config demo scan on a sample repo and print the dashboard",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print facts JSON to stdout",
    )
    parser.add_argument(
        "--fail-on",
        choices=("high", "med"),
        default=None,
        help="exit with code 2 if findings meet or exceed this severity",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colors in --summary/--demo output",
    )
    args = parser.parse_args(argv)

    use_color = (not args.no_color) and sys.stdout.isatty() and ("NO_COLOR" not in os.environ)

    if args.demo:
        with tempfile.TemporaryDirectory(prefix="code_legal_demo_") as tmp:
            demo_root = Path(tmp) / "acme-saas"
            build_demo_repo(demo_root)
            facts = scan_directory(demo_root)
    else:
        root = Path(args.scope).expanduser().resolve()
        if not root.is_dir():
            print(f"Error: directory not found: {root}", file=sys.stderr)
            return 1

        facts = scan_directory(root)
        scope_hash = hashlib.sha1(str(root).encode("utf-8")).hexdigest()[:10]
        cache_dir = Path.home() / ".cache" / "code-legal" / f"{root.name}-{scope_hash}"
        facts_path = cache_dir / "facts.json"
        leads_path = cache_dir / "leads.txt"
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            facts_path.write_text(json.dumps(facts, indent=2), encoding="utf-8")
            leads_path.write_text(build_leads_text(facts), encoding="utf-8")
        except OSError as exc:
            if not (args.json or args.summary):
                print(f"Error: unable to write cache directory {cache_dir}: {exc}", file=sys.stderr)
                return 1

    if args.json:
        print(json.dumps(facts, indent=2))
    elif args.summary or args.demo:
        print(format_summary(facts, use_color=use_color), end="")
    else:
        print(str(facts_path))

    failed, fail_msg = evaluate_fail_on(facts, args.fail_on)
    if failed:
        print(fail_msg, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
