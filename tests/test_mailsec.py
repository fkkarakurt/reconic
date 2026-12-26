import pytest

from reconic.config import build_settings
from reconic.core.model import Target
from reconic.modules.mailsec import MailSecModule, dmarc_verdict, spf_verdict


def test_spf_verdict():
    assert spf_verdict([]) is not None  # missing
    assert spf_verdict(["v=spf1 include:_spf.google.com ~all"]) is None  # fine
    assert spf_verdict(["v=spf1 +all"])[0] == "high"
    assert spf_verdict(["v=spf1 ?all"])[0] == "low"
    # unrelated TXT records should not count as SPF
    assert spf_verdict(["google-site-verification=abc"]) is not None


def test_dmarc_verdict():
    assert dmarc_verdict([]) is not None  # missing
    assert dmarc_verdict(["v=DMARC1; p=reject"]) is None
    assert dmarc_verdict(["v=DMARC1; p=quarantine"]) is None
    assert dmarc_verdict(["v=DMARC1; p=none"])[0] == "low"
    assert dmarc_verdict(["v=DMARC1; sp=reject"])[0] == "low"  # no explicit p=


class DnsFake:
    def __init__(self, root, dmarc):
        self.root, self.dmarc = root, dmarc

    async def resolve(self, name, rdtype="A"):
        if name.startswith("_dmarc."):
            return self.dmarc
        return self.root


def _patch(monkeypatch, root, dmarc):
    import reconic.modules.mailsec as m
    monkeypatch.setattr(m, "Resolver", lambda **kw: DnsFake(root, dmarc))


@pytest.mark.asyncio
async def test_flags_missing_dmarc_and_weak_spf(monkeypatch):
    _patch(monkeypatch, ["v=spf1 +all"], [])
    t = Target(domain="example.com", scheme="https")
    await MailSecModule(build_settings("normal")).run(t, None)
    findings = {f.data["control"]: f for f in t.of_kind("email_spoofing")}
    assert findings["SPF"].severity == "high"
    assert findings["DMARC"].severity == "medium"


@pytest.mark.asyncio
async def test_clean_posture_no_findings(monkeypatch):
    _patch(monkeypatch, ["v=spf1 include:x ~all"], ["v=DMARC1; p=reject"])
    t = Target(domain="example.com", scheme="https")
    await MailSecModule(build_settings("normal")).run(t, None)
    assert t.of_kind("email_spoofing") == []
