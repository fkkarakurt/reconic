from reconic.core import scoring
from reconic.core.model import Finding, Target


def _target_with(*severities):
    t = Target(domain="example.com")
    for i, sev in enumerate(severities):
        t.add(Finding(module="m", kind="k", value=f"v{i}", severity=sev))
    return t


def test_score_is_zero_without_findings():
    assert scoring.score(Target(domain="x"))["score"] == 0


def test_critical_scores_higher_than_noise():
    noisy = scoring.score(_target_with(*(["low"] * 5)))["score"]
    crit = scoring.score(_target_with("critical"))["score"]
    assert crit > noisy


def test_grade_bands():
    assert scoring.score(_target_with())["grade"] == "A"
    assert scoring.score(_target_with("critical", "critical", "high"))["grade"] in ("D", "F")


def test_score_is_bounded_0_100():
    s = scoring.score(_target_with(*(["critical"] * 50)))["score"]
    assert 0 <= s <= 100


def test_correlate_groups_by_host():
    t = Target(domain="example.com")
    t.add(Finding(module="subdomains", kind="subdomain", value="api.example.com",
                  data={"ips": ["1.2.3.4"]}))
    t.add(Finding(module="ports", kind="open_port", value="443",
                  data={"service": "https"}))
    t.add(Finding(module="js", kind="secret", value="aws_access_key: AKIA..."))
    hosts = scoring.correlate(t)
    assert "api.example.com" in hosts
    assert hosts["api.example.com"]["ips"] == ["1.2.3.4"]
    assert hosts["example.com"]["ports"][0]["port"] == "443"
    assert hosts["example.com"]["secrets"]
