"""Runtime configuration and stealth profiles.

A :class:`Settings` object is built once from CLI flags (optionally merged with
a YAML config file) and threaded through the engine and every module. Three
named profiles tune the trade-off between speed and stealth; individual fields
can still be overridden on the command line.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from pathlib import Path

# Default Tor SOCKS5 listener. socks5h resolves DNS through Tor as well.
TOR_PROXY = "socks5://127.0.0.1:9050"


@dataclass
class Settings:
    # --- target / scope ---
    target: str = ""
    scheme: str = "https"  # https | http

    # --- concurrency & performance ---
    concurrency: int = 50          # max simultaneous in-flight requests
    timeout: float = 15.0          # per-request timeout (seconds)
    retries: int = 2               # retries on transient failure

    # --- stealth / transport ---
    rate: float = 0.0              # requests/sec cap, 0 = unlimited
    jitter: float = 0.0            # +/- random delay (seconds) added per request
    rotate_user_agent: bool = True
    proxies: list[str] = field(default_factory=list)  # rotated per request
    follow_redirects: bool = True
    verify_tls: bool = False       # recon targets often have broken chains
    extra_headers: dict[str, str] = field(default_factory=dict)
    waf_adaptive: bool = True      # auto-detect WAF and back off / reshape

    # --- operator anonymity (OpSec: hide the source, never a cloak for abuse) ---
    tor: bool = False              # route HTTP through Tor SOCKS5 (127.0.0.1:9050)
    doh: bool = False              # resolve names over HTTPS, not the system resolver
    anonymous: bool = False        # strict source-anonymity: Tor + DoH + no raw sockets

    # --- modules & output ---
    modules: list[str] = field(default_factory=list)  # empty = all enabled
    output_format: str = "console"  # console | json | jsonl | csv
    output_file: str | None = None
    silent: bool = False            # suppress banner/progress, clean stdout
    wordlist: str | None = None

    # --- content discovery ---
    extensions: list[str] = field(default_factory=list)  # e.g. ["php","bak"]
    content_depth: int = 1          # recursion depth (1 = base level only)
    bypass: bool = False            # attempt 401/403 bypass on blocked paths

    # --- ports ---
    ports: str = "top"              # "top" | "all" | "80,443,8080"

    # --- tech / cve ---
    cve_lookup: bool = False        # query NVD live for identified technologies

    # --- secret verification ---
    verify_secrets: bool = False    # validate found keys read-only against providers

    # --- autonomy ---
    deep: bool = False              # one switch: enable every safe heavy check

    # --- out-of-band (SSRF / blind) ---
    oast_domain: str | None = None  # collaborator domain for out-of-band callbacks

    # --- optional api keys (name -> key); env vars override; keyless works without ---
    api_keys: dict[str, str] = field(default_factory=dict)

    profile_name: str = "normal"

    def egress_proxy(self) -> str | None:
        """The effective outbound proxy: explicit proxy first, else Tor if on."""
        if self.proxies:
            return self.proxies[0]
        if self.tor:
            return TOR_PROXY
        return None

    def merge_file(self, path: Path) -> Settings:
        """Overlay values from a YAML config file (CLI still wins later)."""
        import yaml

        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        known = {f.name for f in dataclasses.fields(self)}
        for key, value in data.items():
            if key in known:
                setattr(self, key, value)
        return self


# Profiles are applied first; explicit CLI flags override the chosen profile.
PROFILES: dict[str, dict] = {
    # Loud and fast. For authorized, time-boxed scans where stealth is moot.
    "aggressive": {
        "concurrency": 150,
        "timeout": 10.0,
        "retries": 1,
        "rate": 0.0,
        "jitter": 0.0,
        "waf_adaptive": False,
    },
    # Balanced default.
    "normal": {
        "concurrency": 50,
        "timeout": 15.0,
        "retries": 2,
        "rate": 0.0,
        "jitter": 0.0,
        "waf_adaptive": True,
    },
    # Low and slow. Rotates identity, throttles hard, backs off on WAF signals.
    "stealth": {
        "concurrency": 8,
        "timeout": 20.0,
        "retries": 3,
        "rate": 5.0,
        "jitter": 0.4,
        "rotate_user_agent": True,
        "waf_adaptive": True,
    },
}


def build_settings(profile: str = "normal") -> Settings:
    """Create a Settings seeded from a named profile."""
    base = PROFILES.get(profile, PROFILES["normal"])
    settings = Settings(profile_name=profile)
    for key, value in base.items():
        setattr(settings, key, value)
    return settings


# Modules that open raw TCP/UDP sockets directly and therefore cannot be routed
# through an HTTP/SOCKS proxy — they would expose the operator's real IP.
LEAKY_MODULES = frozenset({"ports"})


def apply_deep(settings: Settings) -> list[str]:
    """Wire the --deep switch. Returns human-readable notes for the banner.

    Deep is the autonomy switch: it enables every heavy check that is still
    safe-by-default (read-only, non-destructive) so a single run looks at
    everything Reconic can without the operator remembering a dozen flags. It
    does not enable out-of-band checks, which need an external collaborator
    host (set --oast for those), and it changes nothing that mutates a target.
    """
    notes: list[str] = []
    if not settings.deep:
        return notes
    settings.verify_secrets = True
    settings.cve_lookup = True
    settings.bypass = True
    if settings.content_depth < 2:
        settings.content_depth = 2
    notes.append("deep: secret verification + live CVE + 403-bypass + depth 2")
    if not settings.oast_domain:
        notes.append("deep: set --oast <host> to add out-of-band SSRF/XXE/blind-XSS checks")
    return notes


def apply_anonymity(settings: Settings) -> list[str]:
    """Wire the --anonymous profile. Returns human-readable notes for the banner.

    Anonymity here means the *source* is hidden (Tor egress, DNS over HTTPS, no
    identity rotation off): it protects the operator during authorized testing.
    It does not make a scan undetectable to its target, and it is not a tool for
    unauthorized access.
    """
    notes: list[str] = []
    if not settings.anonymous:
        return notes
    settings.tor = True
    settings.doh = True
    settings.rotate_user_agent = True
    notes.append("Tor egress + DNS over HTTPS enabled")
    if settings.modules:
        kept = [m for m in settings.modules if m not in LEAKY_MODULES]
        if kept != settings.modules:
            notes.append("raw-socket modules disabled (would leak real IP)")
        settings.modules = kept
    else:
        # all-modules run: raw-socket scanners are turned off below in the engine
        notes.append("raw-socket modules disabled (would leak real IP)")
    return notes
