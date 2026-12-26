from reconic.core import evasion


def test_path_mutations_cover_known_tricks():
    muts = evasion.path_mutations("admin")
    assert "/admin/" in muts
    assert "/admin/..;/" in muts
    assert "/admin%20" in muts
    assert "/ADMIN" in muts
    # the plain identity spelling is excluded (caller already tried it)
    assert "/admin" not in muts


def test_path_mutations_normalise_slashes():
    assert evasion.path_mutations("/secret/") == evasion.path_mutations("secret")


def test_header_bypasses_include_overrides_and_ip_spoofs():
    headers = list(evasion.header_bypasses("admin"))
    keys = {k for h in headers for k in h}
    assert "X-Forwarded-For" in keys
    assert "X-Original-URL" in keys
    # URL-override points at the real path
    override = [h for h in headers if "X-Original-URL" in h][0]
    assert override["X-Original-URL"] == "/admin"
