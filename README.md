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

Three things set it apart from the usual recon pipeline:

- **A WAF-adaptive stealth engine.** Every HTTP request in the whole tool rides
  one shared transport: rotating identities, a global token-bucket rate limiter,
  jittered pacing, retries with backoff, and automatic WAF/CDN detection that
  throttles and reshapes traffic the moment a protection kicks in.
- **Correlation and risk scoring.** Findings are not a flat list. They roll up
  into a per-host attack-surface view and a single 0–100 exposure score, so you
  know where to look first.
- **Continuous recon.** Snapshot a target and re-run later with `--diff` to see
  only what changed — new subdomains, new ports, new secrets.

## Features

| Module | What it does |
| --- | --- |
| `headers` | HTTP headers + missing security-header analysis |
| `dns` | A/AAAA/CNAME/MX/NS/TXT/SOA record enumeration |
| `subdomains` | 6 passive sources + wordlist brute-force + permutations, with wildcard filtering |
| `ports` | Async TCP scan with banner grabbing |
| `probe` | Live-host probing (scheme, status, title, server, WAF) |
| `takeover` | Subdomain takeover detection via dangling-CNAME fingerprints |
| `tech` | Technology fingerprinting + NVD/CVE correlation (`--cve` for live NVD lookup) |
| `content` | Recursive directory/file discovery with soft-404 filtering, sensitive-file hunting, and `--bypass` for 401/403 bypass testing |
| `js` | Endpoint and secret extraction from JavaScript |
| `vulns` | Non-destructive signals: CORS misconfig, open redirect, reflected-XSS |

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
