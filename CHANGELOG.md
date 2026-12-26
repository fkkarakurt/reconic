# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-26

A ground-up rewrite from a single sequential script into an installable,
modular attack surface intelligence engine.

### Added
- **Stealth engine**: one shared HTTP transport for every module — user-agent
  rotation, proxy pool with per-request rotation, global token-bucket rate
  limiting, jittered pacing, retries with backoff, and automatic WAF/CDN
  detection with adaptive throttling.
- **Correlation & risk scoring**: findings roll up into a per-host attack
  surface view and a 0–100 exposure score with a letter grade.
- **Continuous recon**: `--diff` snapshots a target and surfaces only what
  changed on the next run.
- **Modules**: headers, dns, subdomains (7 keyless passive sources + optional
  keyed sources + brute-force + permutations + wildcard filtering), ports
  (async + banner grabbing), probe, takeover (dangling-CNAME detection), tech
  (self-contained fingerprinting + NVD/CVE correlation, `--cve` for live
  lookup), content (recursive discovery + soft-404 filtering + sensitive-file
  hunting + `--bypass` for 401/403 bypass testing), js (endpoint + secret
  extraction), vulns (CORS, open redirect, reflected-XSS signals).
- **Output**: console (with risk header), json, jsonl, csv, and a
  self-contained HTML report.
- **Packaging**: `pyproject`-based install with a `reconic` entry point;
  pipx, pip and Docker support; CI across Python 3.9/3.11/3.13.

### Changed
- Replaced the abandoned Wappalyzer dependency with an in-house fingerprint
  engine.

### Removed
- The original script-era implementation.
