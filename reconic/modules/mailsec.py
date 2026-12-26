"""Email authentication posture — SPF and DMARC, over DNS only.

A domain with no DMARC policy (or a policy of ``p=none``) and a weak or missing
SPF record can be spoofed: an attacker sends mail that passes basic checks as
the domain, which underpins phishing. These are pure DNS lookups — nothing is
sent to the domain — yet the gap is a commonly accepted report. Each finding is
derived from the record itself, so there is no guessing.
"""

from __future__ import annotations

from reconic.core.model import Finding, Target
from reconic.core.resolver import Resolver
from reconic.core.transport import Transport
from reconic.modules import register
from reconic.modules.base import Module


def spf_verdict(txt_records: list[str]) -> tuple[str, str] | None:
    """Return (severity, note) for the SPF posture, or None if it is fine."""
    spf = next((r for r in txt_records if r.lower().startswith("v=spf1")), None)
    if spf is None:
        return ("medium", "No SPF record — the domain does not declare which hosts "
                          "may send mail as it.")
    low = spf.lower()
    if "+all" in low:
        return ("high", "SPF ends in '+all' — any host is authorised to send as "
                        "the domain.")
    if "?all" in low:
        return ("low", "SPF uses '?all' (neutral) — it authorises nothing in "
                       "practice.")
    return None


def dmarc_verdict(txt_records: list[str]) -> tuple[str, str] | None:
    """Return (severity, note) for the DMARC posture, or None if it is fine."""
    dmarc = next((r for r in txt_records if r.lower().startswith("v=dmarc1")), None)
    if dmarc is None:
        return ("medium", "No DMARC record — receivers have no policy to reject or "
                          "quarantine spoofed mail.")
    policy = ""
    for part in dmarc.split(";"):
        part = part.strip().lower()
        if part.startswith("p="):
            policy = part[2:].strip()
    if policy in ("", "none"):
        return ("low", "DMARC policy is 'p=none' — spoofing is monitored but not "
                       "blocked.")
    return None


@register
class MailSecModule(Module):
    name = "mailsec"
    description = "Email spoofing exposure via SPF/DMARC policy (DNS only)"
    order = 30
    needs_transport = False

    async def run(self, target: Target, transport: Transport | None) -> None:
        resolver = Resolver(timeout=min(5.0, self.settings.timeout),
                            doh=self.settings.doh, proxy=self.settings.egress_proxy())
        apex = target.domain

        root_txt = await resolver.resolve(apex, "TXT")
        dmarc_txt = await resolver.resolve(f"_dmarc.{apex}", "TXT")
        # TXT values often arrive quoted; strip surrounding quotes.
        root_txt = [r.strip('"') for r in root_txt]
        dmarc_txt = [r.strip('"') for r in dmarc_txt]

        spf = spf_verdict(root_txt)
        if spf:
            target.add(Finding(
                module=self.name, kind="email_spoofing", value=f"SPF: {apex}",
                data={"control": "SPF", "note": spf[1]}, severity=spf[0]))

        dmarc = dmarc_verdict(dmarc_txt)
        if dmarc:
            target.add(Finding(
                module=self.name, kind="email_spoofing", value=f"DMARC: {apex}",
                data={"control": "DMARC", "note": dmarc[1]}, severity=dmarc[0]))
