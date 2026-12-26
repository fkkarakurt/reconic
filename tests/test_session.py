from reconic.core import session
from reconic.core.model import Finding, Target


def _target(*values):
    t = Target(domain="example.com")
    for v in values:
        t.add(Finding(module="m", kind="subdomain", value=v))
    return t


def test_diff_detects_only_new_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "STATE_DIR", tmp_path)

    first = _target("a.example.com", "b.example.com")
    assert len(session.new_findings(first)) == 2  # nothing stored yet
    session.save(first)

    second = _target("a.example.com", "b.example.com", "c.example.com")
    fresh = session.new_findings(second)
    assert [f.value for f in fresh] == ["c.example.com"]


def test_no_change_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(session, "STATE_DIR", tmp_path)
    t = _target("a.example.com")
    session.save(t)
    assert session.new_findings(_target("a.example.com")) == []
