from reconic.core import cdn


def test_cloudflare_ip_detected():
    assert cdn.cdn_for_ip("188.114.96.3") == "Cloudflare"
    assert cdn.is_cdn("104.16.0.1")


def test_cloudflare_ipv6_detected():
    # 2a06:98c0::/29 is a published Cloudflare v6 block; apex AAAA records land
    # here and must not be mistaken for an origin.
    assert cdn.cdn_for_ip("2a06:98c1:3120::3") == "Cloudflare"
    assert cdn.cdn_for_ip("2606:4700::1111") == "Cloudflare"


def test_github_pages_ip_detected():
    assert cdn.cdn_for_ip("185.199.108.153") == "GitHub Pages"


def test_non_cdn_ip_is_none():
    assert cdn.cdn_for_ip("8.8.8.8") is None
    assert not cdn.is_cdn("203.0.113.7")


def test_garbage_ip_is_none():
    assert cdn.cdn_for_ip("not-an-ip") is None
