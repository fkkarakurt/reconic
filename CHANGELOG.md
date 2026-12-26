# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **`--deep` autonomy switch**: a single flag that enables every safe,
  non-destructive heavy check at once — live secret verification, NVD CVE
  lookup, 401/403 bypass, and deeper content discovery — so one run covers
  everything Reconic can without juggling a dozen flags. Out-of-band checks
  still require `--oast` (they need an external collaborator host).
- **Email spoofing exposure** (`mailsec`): DNS-only SPF/DMARC posture check that
  flags missing or permissive policies (`+all`, `p=none`, no DMARC).
- **GraphQL schema leak via field suggestions**: when introspection is off, a
  misspelled probe detects "Did you mean" responses that still expose the schema.
- **JWT weakness analysis** (`jwt`): collects every token the scan has seen and,
  entirely offline, recovers HS* secrets that are well-known defaults (forgeable
  tokens) and flags `alg:none`.
- **Host-header injection** (`hostheader`): flags when an attacker-controlled Host
  or X-Forwarded-Host is reflected into a redirect or absolute URL.
- **XXE detection** (`xxe`): targets XML-speaking endpoints and confirms external
  entity injection in-band via a benign file read, with an out-of-band variant
  under `--oast`.
- **Blind XSS planting** (`blindxss`): injects tokened callbacks into logged
  headers, parameters and form fields for out-of-band confirmation of stored XSS
  (`--oast`).
- **Dependency confusion** (`depconfusion`): reads an exposed `package.json` and
  flags dependency names that are unregistered — and therefore claimable — on the
  public npm registry.
- **Stronger CORS checks**: the `null` Origin and look-alike suffix Origins are
  now probed alongside arbitrary-origin reflection.
- **More credential types** recognised and validated (SendGrid, Mailgun, GitLab,
  npm, Shopify, Twilio, Square).
- **SSRF detection** (`ssrf`): confirms server-side request forgery in-band when a
  URL-like parameter makes the server fetch and reflect the cloud metadata
  service, and plants per-parameter out-of-band callbacks with `--oast` for blind
  SSRF.
- **Live credential verification** (`--verify-secrets`): each discovered API key
  gets one read-only call to its own provider; keys that authenticate are
  re-reported as verified/critical, rejected keys are marked dead.
- **Operator anonymity**: `--tor` routes HTTP through Tor, `--doh` resolves names
  over HTTPS (no system-resolver leak), and `--anonymous` combines both and
  disables raw-socket scans that would expose the real IP. `--check-egress`
  reports the address a target would see; an anonymous scan refuses to start if
  the Tor egress is unreachable rather than falling back to a direct connection.
- **Authenticated scanning**: `--cookie` and `--bearer` attach a session to every
  request so the whole tool runs against the logged-in surface; a new `authz`
  module replays privileged endpoints with and without the session and flags
  missing access control.
- **Parameter mining** (`paramminer`): discovers hidden query parameters on known
  paths, so injection modules reach parameters that are built in JavaScript and
  never linked.
- **See past the CDN**: CDN/edge IP attribution labels port results as edge (not
  origin), and a new `origin` module surfaces in-scope hosts, records and MX that
  resolve outside the CDN as origin candidates (potential WAF bypass).
- **Attack-path synthesis**: a `correlate` module verifies endpoints leaked in
  JavaScript against the live target and folds all findings into a short,
  severity-ranked list of attack paths, including cross-signal conclusions.
- **Crawler & parameter discovery** (`crawl`): follows in-scope links and forms,
  mines parameterised URLs from inline scripts and page text, and recovers
  historical URLs from the Wayback Machine, feeding the injection modules.
- **Cloud storage exposure** (`cloudstore`): read-only S3/GCS bucket discovery
  from guessed names and bucket URLs referenced in the site.
- **API surface** (`apis`): GraphQL introspection, exposed OpenAPI/Swagger
  specs, and security.txt.
- **Debug disclosure** (`debugleak`): framework debug-mode / stack-trace
  fingerprints (Django, Flask/Werkzeug, Rails, Laravel/Symfony, ASP.NET, Spring,
  Node).
- **SQL injection** (`sqli`): error-based and boolean-based signals.
- **More injection signals** (`inject`): template injection, local file read and
  CRLF, each with a deterministic oracle.
- Multi-character reflected-XSS oracle (independently probes `<`, `>`, `'`, `"`)
  and static-site-generator fingerprints (Astro, Gatsby, Hugo, Eleventy).

### Improved
- **Subdomain takeover**: ~20 more service fingerprints, plus direct detection of
  dangling CNAMEs whose provider target no longer resolves.
- **SSRF across clouds**: in-band metadata detection now covers AWS, DigitalOcean,
  Alibaba and Oracle, and confirms each hit with a benign control request to rule
  out static reflections.

All new active checks are non-destructive: a single benign request with a strict
oracle; no exploitation, state change or denial of service.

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
