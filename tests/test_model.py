from reconic.core.model import Finding, Target


def test_target_collects_and_filters_findings():
    t = Target(domain="example.com")
    t.add(Finding(module="headers", kind="http_header", value="server"))
    t.add(Finding(module="ports", kind="open_port", value="443"))

    assert len(t.findings) == 2
    assert [f.value for f in t.of_kind("open_port")] == ["443"]
    assert [f.value for f in t.by_module("headers")] == ["server"]
    assert t.base_url == "https://example.com"


def test_target_serialises_to_dict():
    t = Target(domain="example.com")
    t.add(Finding(module="ports", kind="open_port", value="80"))
    data = t.to_dict()
    assert data["domain"] == "example.com"
    assert data["findings"][0]["value"] == "80"
