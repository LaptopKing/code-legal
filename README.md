# code-legal

A lightweight, command-first legal, licensing, privacy, and compliance scanner for codebases.

Designed to pair with `code-audit` and `code-performance` in automated maintenance routines.

## What It Checks

1. **Project Licensing & Attribution**
   - Presence of `LICENSE` / `COPYING` / `NOTICE` / `THIRD_PARTY_NOTICES` files
   - License declarations in `package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`
   - Copyright headers and proprietary/confidentiality markers (`CONFIDENTIAL`, `DO NOT DISTRIBUTE`, `All Rights Reserved`)

2. **Dependency License Risk**
   - Scans dependency manifests and lockfiles (and invokes `license-checker` / `pip-licenses` / `cargo-license` when available)
   - Flags strong copyleft (`GPL`, `AGPL`), non-commercial (`CC-BY-NC`, `RAIL`, `BSL`), or missing/unknown licenses

3. **Privacy, Telemetry & Data Compliance (GDPR / CCPA)**
   - Detects analytics, tracking, and telemetry SDKs (PostHog, Mixpanel, Google Analytics, Sentry, Amplitude, Segment, etc.)
   - Flags PII handling patterns (email, phone, IP logging, cookies, `localStorage` auth/tracking)
   - Checks for `PRIVACY.md` / Privacy Policy / Terms of Service in user-facing or web projects

4. **Scraping, ToS & IP / Provenance Risks**
   - Flags web scraping / automation patterns (`puppeteer`, `playwright`, `beautifulsoup`, `cheerio`, `scrapy`, `User-Agent` spoofing)
   - Flags `robots.txt` bypass hints or hardcoded third-party API/asset URLs
   - Flags AI model weight / dataset license references that may carry non-commercial restrictions

## Quickstart — Try It in 2 Seconds

```bash
python3 scripts/scan.py --demo
```

### See It in Action

```text
CODE-LEGAL · acme-saas · 2 files scanned
──────────────────────────────────────────────────────────────────────────────
LEGAL FILES
  license  MISSING
  notice   MISSING
  privacy  MISSING
  terms    MISSING

MANIFESTS
  package.json: {"license": null, "private": false, "has_dependencies": true}

RISKY DEPENDENCY LICENSES (1)
  [HIGH] [package-lock.json] node_modules/gpl-pdf-kit -> GPL-3.0

CODE & COMPLIANCE LEADS (6)
   1. [HIGH] confidential-marker @ src/scraper.py:1
      Confidentiality/proprietary header found — verify safe to distribute/commit
      # CONFIDENTIAL - internal prototype
   2. [MED] missing-privacy-policy @ package.json
      User-facing web app or email-collecting form detected without a privacy policy file or /privacy route
      Frontend framework dependency detected; privacy: MISSING
   3. [MED] telemetry-sdk @ src/analytics.ts:1
      Analytics/telemetry SDK detected — verify user consent & privacy policy disclosure
      import posthog from "posthog-js";
   4. [MED] cookie-or-tracking @ src/analytics.ts:3
      Cookie/tracking storage usage — verify GDPR/ePrivacy consent if user-facing
      document.cookie = "session=1; path=/";
   5. [MED] telemetry-sdk @ src/analytics.ts:4
      Analytics/telemetry SDK detected — verify user consent & privacy policy disclosure
      posthog.capture("signup", { userId });
   6. [MED] scraping-tos-risk @ src/scraper.py:2
      Web scraping/automation library — verify target site ToS & robots.txt compliance
      from playwright.sync_api import sync_playwright
──────────────────────────────────────────────────────────────────────────────
VERDICT  FAIL · 1 high · 1 risky deps · 5 med
```

## Usage

```bash
python3 ~/projects/code-legal/scripts/scan.py <scope> [options]
```

| Flag | Effect |
|------|--------|
| `-s`, `--summary` | Print a scannable compliance dashboard to stdout |
| `--demo` | Run a zero-config demo scan on a sample repo and print the dashboard |
| `--fail-on {high,med}` | Exit with code `2` if findings meet or exceed the threshold (CI gate) |
| `--json` | Print the full `facts.json` payload to stdout |
| `--no-color` | Disable ANSI colors in `--summary` / `--demo` output |

By default (no flags), `scan.py` writes `facts.json` and `leads.txt` under `~/.cache/code-legal/<scope>-<hash>/` and prints the path to `facts.json`.
