from reconic.config import apply_deep, build_settings


def test_apply_deep_noop_when_off():
    s = build_settings("normal")
    assert apply_deep(s) == []
    assert not s.verify_secrets and not s.cve_lookup and not s.bypass


def test_apply_deep_enables_every_safe_heavy_check():
    s = build_settings("normal")
    s.deep = True
    notes = apply_deep(s)
    assert s.verify_secrets and s.cve_lookup and s.bypass
    assert s.content_depth >= 2
    assert notes  # banner notes present


def test_apply_deep_keeps_deeper_user_depth():
    s = build_settings("normal")
    s.deep = True
    s.content_depth = 5
    apply_deep(s)
    assert s.content_depth == 5  # never shrinks an explicit, deeper setting


def test_apply_deep_hints_oast_when_unset():
    s = build_settings("normal")
    s.deep = True
    notes = apply_deep(s)
    assert any("oast" in n.lower() for n in notes)

    s2 = build_settings("normal")
    s2.deep = True
    s2.oast_domain = "x.oast.example"
    notes2 = apply_deep(s2)
    assert not any("oast" in n.lower() for n in notes2)
