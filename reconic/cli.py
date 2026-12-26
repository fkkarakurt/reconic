"""Command-line interface.

Usage mirrors the ergonomics of modern recon tooling: a target plus flags, with
stealth governed by a named profile that individual flags can override. Status
goes to stderr; requested machine output goes to stdout so Reconic chains into
other tools cleanly.
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from reconic import __version__
from reconic.config import (
    PROFILES,
    Settings,
    apply_anonymity,
    apply_deep,
    build_settings,
)
from reconic.console import console, die, show_banner
from reconic.core.engine import run_scan
from reconic.modules import (
    REGISTRY,
    loader,  # noqa: F401  (registers modules)
)
from reconic.output import writers


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reconic",
        description="Stealth-first attack surface intelligence toolkit.",
        epilog="example: reconic -u example.com --profile stealth -o json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-u", "--url", dest="target", help="target domain")
    parser.add_argument("--version", action="version", version=f"reconic {__version__}")
    parser.add_argument(
        "--list-modules", action="store_true", help="list available modules and exit"
    )

    scheme = parser.add_mutually_exclusive_group()
    scheme.add_argument("--https", action="store_true", help="use HTTPS (default)")
    scheme.add_argument("--http", action="store_true", help="use HTTP")

    parser.add_argument(
        "--profile",
        choices=sorted(PROFILES.keys()),
        default="normal",
        help="stealth/speed profile (default: normal)",
    )
    parser.add_argument(
        "-m", "--modules", help="comma-separated module names (default: all)"
    )
    parser.add_argument("--config", help="path to a YAML config file")

    out = parser.add_argument_group("output")
    out.add_argument(
        "-o",
        "--output",
        dest="output_format",
        choices=["console", "json", "jsonl", "csv", "html"],
        default="console",
        help="output format (default: console)",
    )
    out.add_argument("-O", "--output-file", help="write output to a file instead of stdout")
    out.add_argument(
        "--silent", action="store_true", help="suppress banner/progress; clean stdout"
    )
    out.add_argument(
        "--diff",
        action="store_true",
        help="compare against the last scan of this target and highlight new findings",
    )

    perf = parser.add_argument_group("performance & stealth")
    perf.add_argument("-c", "--concurrency", type=int, help="max in-flight requests")
    perf.add_argument("-t", "--timeout", type=float, help="per-request timeout (s)")
    perf.add_argument("--retries", type=int, help="retries on transient failure")
    perf.add_argument("--rate", type=float, help="requests/sec cap (0 = unlimited)")
    perf.add_argument("--jitter", type=float, help="max random delay per request (s)")
    perf.add_argument(
        "--proxy",
        action="append",
        default=[],
        metavar="URL",
        help="proxy URL (repeatable; rotated per request)",
    )
    perf.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="K:V",
        help="extra header sent on every request (repeatable)",
    )
    perf.add_argument(
        "--no-waf-adaptive",
        action="store_true",
        help="disable automatic WAF detection and throttling",
    )
    perf.add_argument("--wordlist", help="wordlist path for discovery modules")

    parser.add_argument(
        "--deep", action="store_true",
        help="autonomy switch: enable every safe heavy check in one flag "
             "(secret verification + live CVE + 403-bypass + deeper discovery)")
    parser.add_argument(
        "--verify-secrets", action="store_true",
        help="validate discovered API keys with a read-only call to each provider")
    parser.add_argument(
        "--oast", metavar="DOMAIN",
        help="collaborator domain for out-of-band SSRF callbacks "
             "(e.g. your Burp Collaborator or interactsh host)")

    authg = parser.add_argument_group("authentication")
    authg.add_argument("--cookie", metavar="C",
                       help="session cookie sent on every request (authenticated scan)")
    authg.add_argument("--bearer", metavar="TOKEN",
                       help="OAuth/JWT bearer token sent as Authorization on every request")

    anon = parser.add_argument_group("anonymity (operator OpSec)")
    anon.add_argument("--tor", action="store_true",
                      help="route HTTP through Tor (SOCKS5 127.0.0.1:9050)")
    anon.add_argument("--doh", action="store_true",
                      help="resolve names over HTTPS instead of the system resolver")
    anon.add_argument("--anonymous", action="store_true",
                      help="strict source-anonymity: Tor + DoH + disable raw-socket scans")
    anon.add_argument("--check-egress", action="store_true",
                      help="print the public IP a target would see, then exit")

    disc = parser.add_argument_group("content discovery")
    disc.add_argument(
        "-x",
        "--extensions",
        help="comma-separated file extensions to append (e.g. php,bak,zip)",
    )
    disc.add_argument(
        "--depth", type=int, help="content-discovery recursion depth (default 1)"
    )
    disc.add_argument(
        "--ports",
        help="ports to scan: 'top' (default), 'all', or a list like 80,443,8080",
    )
    disc.add_argument(
        "--bypass",
        action="store_true",
        help="attempt 401/403 bypass techniques on blocked paths",
    )
    disc.add_argument(
        "--cve",
        action="store_true",
        help="query NVD live for CVEs of identified technologies",
    )
    return parser


def _apply_overrides(settings: Settings, args: argparse.Namespace) -> Settings:
    settings.target = args.target
    settings.scheme = "http" if args.http else "https"
    if args.modules:
        settings.modules = [m.strip() for m in args.modules.split(",") if m.strip()]
    settings.output_format = args.output_format
    settings.output_file = args.output_file
    settings.silent = args.silent
    if args.wordlist:
        settings.wordlist = args.wordlist
    if args.extensions:
        settings.extensions = [e.strip() for e in args.extensions.split(",") if e.strip()]
    if args.depth is not None:
        settings.content_depth = args.depth
    if args.ports:
        settings.ports = args.ports
    if args.bypass:
        settings.bypass = True
    if args.cve:
        settings.cve_lookup = True
    if getattr(args, "deep", False):
        settings.deep = True
    if getattr(args, "verify_secrets", False):
        settings.verify_secrets = True
    if getattr(args, "oast", None):
        settings.oast_domain = args.oast.strip().lstrip(".")

    # Explicit perf/stealth flags override the profile.
    for attr in ("concurrency", "timeout", "retries", "rate", "jitter"):
        value = getattr(args, attr)
        if value is not None:
            setattr(settings, attr, value)
    if args.proxy:
        settings.proxies = args.proxy
    if args.no_waf_adaptive:
        settings.waf_adaptive = False
    if getattr(args, "tor", False):
        settings.tor = True
    if getattr(args, "doh", False):
        settings.doh = True
    if getattr(args, "anonymous", False):
        settings.anonymous = True
    for raw in args.header:
        if ":" in raw:
            key, _, value = raw.partition(":")
            settings.extra_headers[key.strip()] = value.strip()
    if getattr(args, "cookie", None):
        settings.extra_headers["Cookie"] = args.cookie
    if getattr(args, "bearer", None):
        settings.extra_headers["Authorization"] = f"Bearer {args.bearer}"
    return settings


def _egress_ip(settings: Settings) -> str | None:
    from reconic.core.transport import Transport

    async def _run():
        async with Transport(settings) as tr:
            return await tr.egress_ip()

    try:
        return asyncio.run(_run())
    except Exception:
        return None


def _check_egress(settings: Settings) -> int:
    """Report the public IP a target would see, then exit."""
    via = settings.egress_proxy() or "direct connection"
    console.print(f"[muted]egress via[/muted] {via}")
    ip = _egress_ip(settings)
    if ip:
        console.print(f"[good]egress IP:[/good] {ip}")
        return 0
    console.print("[warn]could not determine egress IP[/warn] "
                  "(is Tor/the proxy running?)")
    return 1


def _warn_egress(settings: Settings) -> None:
    """On an anonymous scan, confirm the egress before any target traffic."""
    from reconic.console import err_console

    ip = _egress_ip(settings)
    if ip:
        err_console.print(f"[muted]anon:[/muted] egress IP is {ip}")
    else:
        die("anonymous scan requested but the egress is unreachable "
            "(is Tor running on 127.0.0.1:9050?) — refusing to leak the real IP")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_modules:
        for name in sorted(REGISTRY, key=lambda n: REGISTRY[n].order):
            console.print(f"  [accent]{name:<16}[/accent] {REGISTRY[name].description}")
        return 0

    if not args.target:
        parser.error("a target is required (-u/--url)")

    settings = build_settings(args.profile)
    if args.config:
        settings.merge_file(Path(args.config))
    settings = _apply_overrides(settings, args)
    deep_notes = apply_deep(settings)
    anon_notes = apply_anonymity(settings)

    if args.check_egress:
        return _check_egress(settings)

    if not settings.silent:
        show_banner()
        if deep_notes:
            from reconic.console import err_console
            for note in deep_notes:
                err_console.print(f"[muted]{note}[/muted]")
        if anon_notes:
            from reconic.console import err_console
            for note in anon_notes:
                err_console.print(f"[muted]anon:[/muted] {note}")
            _warn_egress(settings)

    try:
        target = asyncio.run(run_scan(settings))
    except ValueError as exc:
        die(str(exc))
    except KeyboardInterrupt:
        die("interrupted", code=130)

    if args.diff:
        from reconic.console import err_console
        from reconic.core import session

        fresh = session.new_findings(target)
        if not settings.silent:
            if fresh:
                err_console.print(f"\n[good]{len(fresh)} new since last scan:[/good]")
                for f in fresh:
                    err_console.print(f"  [accent]+[/accent] {f.kind}: {f.value}")
            else:
                err_console.print("\n[muted]no change since last scan[/muted]")
        session.save(target)

    writers.write(
        target, settings.output_format, settings.output_file, silent=settings.silent
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
