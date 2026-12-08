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

## Usage

```bash
python3 ~/projects/code-legal/scripts/scan.py <scope>
```

Outputs `facts.json` and `leads.txt` under `~/.cache/code-legal/<scope>-<hash>/`.
