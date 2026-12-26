from reconic.modules.subdomains import SubdomainsModule

DOMAIN = "example.com"


def test_permute_generates_prefixed_and_suffixed_labels():
    out = SubdomainsModule._permute({"api.example.com"}, DOMAIN)
    assert "dev-api.example.com" in out
    assert "api-dev.example.com" in out
    # every result stays in scope
    assert all(h.endswith(".example.com") for h in out)


def test_permute_skips_multilevel_labels():
    # "a.b.example.com" has a dotted left label; it should not be permuted.
    out = SubdomainsModule._permute({"a.b.example.com"}, DOMAIN)
    assert out == set()


def test_permute_ignores_out_of_scope_hosts():
    assert SubdomainsModule._permute({"api.evil.com"}, DOMAIN) == set()
