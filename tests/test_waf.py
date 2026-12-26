from reconic.core import waf


def test_detects_cloudflare_by_header():
    v = waf.fingerprint(200, {"cf-ray": "abc", "server": "cloudflare"})
    assert v.detected and v.vendor == "Cloudflare"


def test_detects_by_block_status_without_vendor():
    v = waf.fingerprint(403, {"server": "nginx"})
    assert v.detected and v.vendor is None
    assert "block-status" in v.reason


def test_clean_response_is_not_flagged():
    v = waf.fingerprint(200, {"server": "nginx"})
    assert not v.detected
    assert bool(v) is False
