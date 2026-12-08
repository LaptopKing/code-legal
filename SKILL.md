---
name: code-legal
description: Audit a codebase for legal, licensing, privacy, compliance, and IP risks. Runs deterministic static checks via scripts/scan.py (missing LICENSE, copyleft/non-commercial dependencies, GDPR/PII/telemetry SDKs, missing privacy policy/ToS, scraping/ToS risks, confidential headers) and outputs facts.json + leads.txt for agent judgement. Use whenever asked to check legal issues, license compliance, privacy/GDPR readiness, or IP risks in a repo.
---

# Code Legal & Compliance Audit

Command-first legal, licensing, privacy, and compliance scanner—built to mirror `code-audit` and `code-performance`.

## 1. Run the Scan

```bash
python3 ~/projects/code-legal/scripts/scan.py <scope>
```

- Prints the path to `facts.json` (cached under `~/.cache/code-legal/<scope>-<hash>/`), with `leads.txt` alongside it.
- Read `facts.json` summary keys with `jq` (do not dump huge files blindly).

## 2. Judgement Pass

Review `leads.txt` and `facts.json`:
1. **Licensing**: Is there a `LICENSE` file? Does `package.json` / `pyproject.toml` match? Are any dependencies `GPL`/`AGPL`/non-commercial in a proprietary or permissive project?
2. **Privacy & Data**: If the project collects user data, uses analytics/telemetry, or serves a web UI/API, is there a Privacy Policy, consent mechanism, and safe PII handling?
3. **Scraping & Third-Party ToS**: Are scraping tools or third-party APIs used in a way that violates Terms of Service or `robots.txt`?
4. **Confidentiality & IP**: Are there leaked `CONFIDENTIAL` / `PROPRIETARY` headers or unlicensed third-party assets?

## 3. Output

Summarize findings by severity (`high`, `med`, `low`), separating **confirmed legal/compliance gaps** from **false positives** (e.g., dev-only test fixtures or internal-only scripts), and list concrete remediation steps.
