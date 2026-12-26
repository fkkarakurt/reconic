"""Attack-path synthesis — the correlation layer.

Individual findings are observations; an operator wants conclusions. This module
reads the whole finding set and emits a small, ranked list of *attack paths*:
the handful of things actually worth acting on, each with the evidence behind it
and why it matters. It also draws cross-signal conclusions no single finding
states on its own — a versioned technology plus a matching CVE on a reachable
host, or a non-CDN origin IP while the apex is WAF-fronted (a bypass route).
"""

from __future__ import annotations

from reconic.core.model import Finding, Target

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _path(title: str, severity: str, why: str, evidence: str) -> Finding:
    return Finding(
        module="correlate",
        kind="attack_path",
        value=title,
        data={"why": why, "evidence": evidence},
        severity=severity,
    )


def build_attack_paths(target: Target) -> list[Finding]:
    paths: list[Finding] = []
    f_by_kind: dict[str, list[Finding]] = {}
    for f in target.findings:
        f_by_kind.setdefault(f.kind, []).append(f)

    # --- direct high-signal findings promoted to paths ---
    for s in f_by_kind.get("secret_verified", []):
        paths.append(_path(
            f"LIVE credential ({s.data.get('type', 'secret')})", s.severity,
            "A credential is exposed AND confirmed live against its provider.",
            s.value))

    verified_secrets = {s.value.split(": ", 1)[-1]
                        for s in f_by_kind.get("secret_verified", [])}
    for s in f_by_kind.get("secret", []):
        if s.data.get("secret") in verified_secrets:
            continue  # already promoted as a verified live credential
        paths.append(_path(
            f"Leaked credential ({s.data.get('type', 'secret')})", s.severity,
            "A credential is exposed in client-side code; validate and report it.",
            s.value))

    for b in f_by_kind.get("cloud_bucket", []):
        if b.data.get("state") == "public":
            paths.append(_path(
                f"Public cloud bucket: {b.data.get('bucket', b.value)}", b.severity,
                "Object storage outside the WAF is publicly listable; review its "
                "contents for exposed data.", b.value))

    for t in f_by_kind.get("subdomain_takeover", []):
        paths.append(_path(
            f"Subdomain takeover: {t.value}", t.severity,
            f"Dangling CNAME to {t.data.get('service', 'a service')} is claimable.",
            t.value))

    for p in f_by_kind.get("path", []):
        if _SEV_RANK.get(p.severity, 0) >= _SEV_RANK["high"]:
            paths.append(_path(
                f"Exposed sensitive file: {p.value.rsplit('/', 1)[-1]}", p.severity,
                "A sensitive file is directly accessible.", p.value))

    for d in f_by_kind.get("debug_disclosure", []):
        if _SEV_RANK.get(d.severity, 0) >= _SEV_RANK["medium"]:
            paths.append(_path(
                f"Debug mode exposed: {d.data.get('framework', 'app')}", d.severity,
                "A framework debug/error page leaks internal detail; it may expose "
                "source, config, environment or an interactive console.", d.value))

    for g in f_by_kind.get("graphql_introspection", []):
        paths.append(_path(
            f"GraphQL introspection open: {g.value}", g.severity,
            "The full GraphQL schema is readable — map mutations and fields for "
            "authorization and business-logic testing.", g.value))

    for g in f_by_kind.get("graphql_suggestion", []):
        paths.append(_path(
            f"GraphQL schema recoverable: {g.value}", g.severity,
            "Field suggestions leak the schema despite introspection being off.",
            g.value))

    for s in f_by_kind.get("api_spec", []):
        paths.append(_path(
            f"Exposed API spec: {s.value}", s.severity,
            "A public OpenAPI/Swagger spec maps every endpoint and parameter.",
            s.value))

    for bac in f_by_kind.get("broken_access_control", []):
        paths.append(_path(
            f"Missing access control: {bac.value}", bac.severity,
            "A privileged endpoint serves its content without a session.",
            bac.value))

    for a in f_by_kind.get("access_bypass", []):
        paths.append(_path(
            f"Access-control bypass: {a.value}", a.severity,
            f"A blocked path was reached via {a.data.get('technique', 'a bypass')}.",
            a.value))

    for c in f_by_kind.get("cors_misconfig", []):
        if _SEV_RANK.get(c.severity, 0) >= _SEV_RANK["medium"]:
            paths.append(_path(
                f"Exploitable CORS: {c.value}", c.severity,
                c.data.get("note", "Cross-origin policy is too permissive."), c.value))

    for r in f_by_kind.get("open_redirect", []):
        paths.append(_path(
            f"Open redirect: {r.value}", r.severity,
            f"The '{r.data.get('parameter', 'redirect')}' parameter redirects off-site.",
            r.value))

    for sq in f_by_kind.get("sql_injection", []):
        paths.append(_path(
            f"SQL injection: {sq.value}", sq.severity,
            f"A {sq.data.get('database', 'SQL')} error is triggered via the "
            f"'{sq.data.get('parameter', '?')}' parameter.", sq.value))

    for dc in f_by_kind.get("dependency_confusion", []):
        paths.append(_path(
            f"Dependency confusion: {dc.value}", dc.severity,
            "An exposed manifest names a package not on the public registry — "
            "claimable for a supply-chain attack.", dc.value))

    for sr in f_by_kind.get("ssrf", []):
        paths.append(_path(
            f"SSRF: {sr.value}", sr.severity,
            sr.data.get("note", "The server fetches an attacker-controlled URL."),
            sr.value))

    for es in f_by_kind.get("email_spoofing", []):
        if _SEV_RANK.get(es.severity, 0) >= _SEV_RANK["high"]:
            paths.append(_path(
                f"Email spoofing: {es.value}", es.severity,
                es.data.get("note", "Weak email authentication allows spoofing."),
                es.value))

    for hh in f_by_kind.get("host_header_injection", []):
        paths.append(_path(
            f"Host-header injection: {hh.value}", hh.severity,
            hh.data.get("note", "An attacker-controlled Host is reflected."),
            hh.value))

    for jw in f_by_kind.get("jwt_weakness", []):
        paths.append(_path(
            f"Forgeable JWT: {jw.value}", jw.severity,
            jw.data.get("note", "The token's signature can be forged."),
            jw.value))

    for xe in f_by_kind.get("xxe", []):
        paths.append(_path(
            f"XXE: {xe.value}", xe.severity,
            xe.data.get("note", "An XML external entity was resolved server-side."),
            xe.value))

    for ti in f_by_kind.get("template_injection", []):
        paths.append(_path(
            f"Template injection: {ti.value}", ti.severity,
            "{{7*7}} evaluated server-side — often a path to code execution.",
            ti.value))

    for lf in f_by_kind.get("lfi", []):
        paths.append(_path(
            f"Local file read: {lf.value}", lf.severity,
            "The server returned /etc/passwd — arbitrary file read.", lf.value))

    for cl in f_by_kind.get("crlf_injection", []):
        paths.append(_path(
            f"CRLF injection: {cl.value}", cl.severity,
            "An injected header was honoured — response splitting / header "
            "injection.", cl.value))

    for x in f_by_kind.get("xss_signal", []):
        paths.append(_path(
            f"Reflected input: {x.value}", x.severity,
            "Injected markup is reflected; test for XSS.", x.value))

    # --- cross-signal conclusions ---
    # Vulnerable component that is actually reachable (tech + CVE + live host).
    live = f_by_kind.get("live_host", [])
    for cve in f_by_kind.get("cve", []):
        tech = cve.data.get("technology", "")
        if live and _SEV_RANK.get(cve.severity, 0) >= _SEV_RANK["high"]:
            paths.append(_path(
                f"Vulnerable component reachable: {cve.value}", cve.severity,
                f"{tech} is exposed on a live host and has a known CVE "
                f"(CVSS {cve.data.get('cvss', '?')}).",
                f"{cve.value} / {tech}"))

    # Non-CDN origin IP while the apex is WAF-fronted = potential WAF bypass.
    if target.meta.get("cdn"):
        for o in f_by_kind.get("origin_candidate", []):
            paths.append(_path(
                f"Possible WAF bypass via origin {o.value}", "medium",
                f"{o.value} (via {o.data.get('source', '?')}) resolves outside "
                f"{target.meta['cdn']}; hitting it directly may bypass the WAF.",
                o.value))

    paths.sort(key=lambda f: _SEV_RANK.get(f.severity, 0), reverse=True)
    return paths
