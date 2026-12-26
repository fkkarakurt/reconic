from reconic.core.model import Finding, Target
from reconic.core.paths import build_attack_paths


def test_secret_and_takeover_become_attack_paths():
    t = Target(domain="example.com")
    t.add(Finding(module="js", kind="secret", value="aws: AKIA...",
                  data={"type": "aws_access_key"}, severity="critical"))
    t.add(Finding(module="takeover", kind="subdomain_takeover", value="x.example.com",
                  data={"service": "GitHub Pages"}, severity="high"))
    paths = build_attack_paths(t)
    titles = [p.value for p in paths]
    assert any("Leaked credential" in x for x in titles)
    assert any("Subdomain takeover" in x for x in titles)
    # highest severity first
    assert paths[0].severity == "critical"


def test_cross_signal_vulnerable_component_requires_live_host():
    base = Target(domain="example.com")
    base.add(Finding(module="tech", kind="cve", value="CVE-2021-1",
                     data={"technology": "nginx 1.1", "cvss": 9.8}, severity="critical"))
    # no live host -> no cross-signal path
    assert not any(p.value.startswith("Vulnerable component") for p in build_attack_paths(base))

    base.add(Finding(module="probe", kind="live_host", value="https://example.com"))
    paths = build_attack_paths(base)
    assert any(p.value.startswith("Vulnerable component reachable") for p in paths)


def test_origin_bypass_path_only_when_cdn_fronted():
    t = Target(domain="example.com")
    t.add(Finding(module="origin", kind="origin_candidate", value="203.0.113.7",
                  data={"source": "subdomain mail.example.com"}, severity="medium"))
    assert not any("WAF bypass" in p.value for p in build_attack_paths(t))

    t.meta["cdn"] = "Cloudflare"
    assert any("WAF bypass" in p.value for p in build_attack_paths(t))
