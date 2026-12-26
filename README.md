<p align="center">
  <img src="https://github.com/fkkarakurt/reconic/blob/main/assets/reconicLogo.png?raw=true" alt="Reconic">
</p>

<h1 align="center">Reconic</h1>

<p align="center"><b>Stealth-first attack surface intelligence toolkit</b></p>

<p align="center">
  One command maps a target's attack surface, correlates it into a single
  risk-scored picture, and does it quietly enough to survive a WAF.
</p>

---

Reconic is an all-in-one reconnaissance engine for bug-bounty hunters and
offensive security teams. Instead of printing ten disconnected tables, every
module feeds one correlated model — host → IPs → ports → services → technology →
CVEs → endpoints → secrets — which is then scored and rendered as console tables,
machine-readable output, or a self-contained HTML report.

What sets it apart from the usual recon pipeline:

- **A WAF-adaptive stealth engine.** Every HTTP request in the whole tool rides
  one shared transport: rotating identities, a global token-bucket rate limiter,
  jittered pacing, retries with backoff, and automatic WAF/CDN detection that
  throttles and reshapes traffic the moment a protection kicks in — so recon
  finishes instead of getting you blocked.
- **It sees past the CDN.** When a target is fronted by Cloudflare or another
  edge, port results are labelled as edge (not origin), and origin discovery
  surfaces in-scope hosts and records that resolve outside the CDN — the real
  server you can often reach directly, bypassing the WAF.
- **Correlation into ranked attack paths.** Findings are not a flat list. They
  roll up into a per-host view, a single 0–100 exposure score, and a short,
  severity-ranked list of attack paths — including cross-signal conclusions no
  single check states on its own (a versioned technology with a matching CVE on
  a reachable host; an origin IP behind a WAF).
- **Broad, non-destructive detection.** Injection signals (SQL, reflected XSS,
  template, local-file-read, CRLF), exposed cloud storage, self-documenting APIs
  (GraphQL introspection, OpenAPI/Swagger), debug-mode disclosure, secrets in
  JavaScript, and subdomain takeover — every check is a single benign request
  with a strict oracle, tuned for few false positives.
- **Continuous recon.** Snapshot a target and re-run later with `--diff` to see
  only what changed — new subdomains, new ports, new secrets.

Reconic surfaces known-class exposures and misconfigurations with high
confidence, and maps the input surface — endpoints, parameters, APIs — so you
can hunt the business-logic bugs a scanner can never find on its own. It does
not promise to find every vulnerability; no tool honestly can.

## Features

| Module | What it does |
| --- | --- |
| `headers` | HTTP headers + missing security-header analysis |
| `dns` | A/AAAA/CNAME/MX/NS/TXT/SOA record enumeration |
| `subdomains` | passive sources + wordlist brute-force + permutations, with wildcard filtering |
| `origin` | Origin discovery behind a CDN/WAF (in-scope hosts, records and MX outside the CDN) |
| `ports` | Async TCP scan with banner grabbing, CDN edge-port labelling |
| `probe` | Live-host probing (scheme, status, title, server, WAF) |
| `takeover` | Subdomain takeover detection via dangling-CNAME fingerprints |
| `tech` | Technology fingerprinting + NVD/CVE correlation (`--cve` for live NVD lookup) |
| `crawl` | Page crawl + parameter discovery (forms, links, inline-script URLs, Wayback) |
| `paramminer` | Discovers hidden query parameters on known paths by probing a name list |
| `content` | Recursive directory/file discovery with soft-404 filtering, sensitive-file hunting, and `--bypass` for 401/403 bypass testing |
| `js` | Endpoint and secret extraction from JavaScript |
| `cloudstore` | Exposed S3/GCS bucket discovery (read-only) |
| `apis` | GraphQL introspection, exposed OpenAPI/Swagger specs, security.txt |
| `debugleak` | Debug-mode / stack-trace disclosure (Django, Rails, Laravel, Spring, …) |
| `vulns` | Non-destructive signals: CORS misconfig, open redirect, reflected XSS |
| `sqli` | SQL injection signal — error-based, quote-syntax and boolean-based |
| `inject` | Confirmable injection signals: template injection, local file read, CRLF |
| `hostheader` | Host-header injection (password-reset poisoning primitive) |
| `mailsec` | Email spoofing exposure via weak/missing SPF and DMARC (DNS only) |
| `jwt` | JWT weaknesses: forgeable default secrets and `alg:none` (offline) |
| `ssrf` | Server-side request forgery — in-band cloud-metadata reflection + out-of-band (`--oast`) |
| `xxe` | XML external entity on XML-speaking endpoints — in-band file read + out-of-band (`--oast`) |
| `blindxss` | Plants tokened stored-XSS callbacks in headers/params/forms for out-of-band confirmation (`--oast`) |
| `depconfusion` | Dependency confusion: unclaimed packages named in an exposed manifest |
| `verifysecrets` | Confirms whether discovered API keys are live via a read-only provider call (`--verify-secrets`) |
| `authz` | Missing access-control checks on an authenticated scan |
| `correlate` | Verifies leaked endpoints and synthesises ranked attack paths |

Every active check is non-destructive by design: a single benign request with a
deterministic oracle. Reconic emits *signals* to confirm and report — it does
not exploit, mutate state, or attempt denial of service.

## Installation

Reconic installs as a single command. Python 3.9+.

```sh
# with pipx (recommended — isolated, global `reconic` command)
pipx install git+https://github.com/fkkarakurt/reconic

# or with pip
pip install git+https://github.com/fkkarakurt/reconic

# or from a clone
git clone https://github.com/fkkarakurt/reconic && cd reconic
pip install .
```

### Docker

```sh
docker build -t reconic .
docker run --rm reconic -u example.com
```

## Usage

```sh
# full scan, console output
reconic -u example.com

# one-shot deep scan: every safe heavy check in a single flag
# (secret verification + live CVE + 403-bypass + deeper discovery)
reconic -u example.com --deep

# low-and-slow against a protected target
reconic -u example.com --profile stealth

# only discovery, machine-readable, piped into another tool
reconic -u example.com -m subdomains,probe -o jsonl --silent

# content discovery with extensions and recursion
reconic -u example.com -m content -x php,bak,zip --depth 2

# content discovery that also tries 401/403 bypass techniques
reconic -u example.com -m content --bypass

# fingerprint technologies and pull live CVEs from NVD
reconic -u example.com -m tech --cve

# full port sweep through a proxy
reconic -u example.com -m ports --ports all --proxy http://127.0.0.1:8080

# authenticated scan: the whole tool runs with your session
reconic -u example.com --cookie "session=..."
reconic -u example.com --bearer "<jwt>"

# anonymous scan: Tor egress + DNS over HTTPS, raw-socket scans disabled
reconic -u example.com --anonymous
reconic -u example.com --check-egress   # confirm the IP a target would see

# confirm whether leaked API keys are actually live
reconic -u example.com --verify-secrets

# out-of-band SSRF: plant callbacks at your own collaborator
reconic -u example.com --oast your-id.oast.live

# generate a shareable HTML report
reconic -u example.com -o html

# continuous recon: show only what changed since last time
reconic -u example.com --diff
```

### Profiles

| Profile | Posture |
| --- | --- |
| `aggressive` | Loud and fast; high concurrency, no throttling |
| `normal` | Balanced default |
| `stealth` | Low and slow; identity rotation, hard rate limit, WAF back-off |

Any profile value can be overridden per flag (`--rate`, `--jitter`,
`--concurrency`, `--timeout`, `--proxy`, `-H/--header`, `--no-waf-adaptive`).

### Output

`console` (default, with risk score), `json`, `jsonl`, `csv`, and `html`.
Status and progress always go to stderr, so `--silent` keeps stdout clean for
piping. Write to a file with `-O/--output-file`. Open
[`assets/sample-report.html`](assets/sample-report.html) for a preview of the
HTML report.

### API keys are optional

Reconic's discovery is built to be powerful **without any API keys** — seven
keyless passive sources (crt.sh, certspotter, hackertarget, rapiddns, Wayback,
urlscan, Common Crawl) plus brute-force, permutations and DNS validation already
cover what paid providers do. If you *do* have keys, drop them in and they are
used as an extra boost; without them nothing is lost.

```sh
export RECONIC_SECURITYTRAILS_KEY=...   # optional
export RECONIC_VIRUSTOTAL_KEY=...       # optional
export RECONIC_SHODAN_KEY=...           # optional
```

Keys can also be set under `api_keys:` in the config file. Environment variables
take precedence.

### Configuration file

Pass a YAML file with `--config` to set any option; command-line flags still win.

## Responsible use

Reconic is built for **authorized** security testing: your own assets,
engagements with written permission, and bug-bounty programs within their
published scope. Scanning systems you are not authorized to test may be illegal.
You are responsible for how you use it. The default profiles throttle themselves;
please keep it that way on shared infrastructure.

## Development

```sh
pip install -e ".[dev]"
ruff check reconic
pytest -q
```

## License

MIT — see [LICENSE](LICENSE).
