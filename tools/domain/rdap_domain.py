"""Deep RDAP domain intelligence: registrar, abuse email, domain age in days, DNSSEC & nameservers."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Set

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


def _parse_entities(entities: List[Dict[str, Any]], registrars: Set[str], emails: Set[str]) -> None:
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        roles = set(ent.get("roles") or [])
        vcard = (ent.get("vcardArray") or [None, []])[1]
        for item in vcard if isinstance(vcard, list) else []:
            if not isinstance(item, list) or len(item) < 4:
                continue
            prop = str(item[0]).lower()
            val = sanitize_external_text(str(item[3]), 120)
            if prop == "fn" and val and ("registrar" in roles or "registrant" in roles):
                registrars.add(val)
            elif prop == "email" and "@" in val:
                emails.add(val.lower())
        if ent.get("entities"):
            _parse_entities(ent["entities"], registrars, emails)


class DomainRDAPLookup(BaseOSINTTool):
    name = "domain_rdap_lookup"
    category = "domain"
    description = "Queries RDAP for registrar, abuse contact, domain age (days), DNSSEC status, nameservers & events."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        url = f"https://rdap.org/domain/{domain}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped", source_url=url)

        code, p, err = fetch_json(url, config, timeout=10)
        if code != 200 or not isinstance(p, dict):
            return ToolResult(self.name, self.category, domain, "no_data" if code in (404, 0) else "error", source_url=url, error=err)

        ns = [n.get("ldhName") for n in (p.get("nameservers") or []) if isinstance(n, dict) and n.get("ldhName")]
        events = {e.get("eventAction"): e.get("eventDate") for e in (p.get("events") or []) if isinstance(e, dict)}
        registrars: Set[str] = set()
        emails: Set[str] = set()
        _parse_entities(p.get("entities") or [], registrars, emails)

        domain_age_days = None
        reg_ts = events.get("registration")
        if isinstance(reg_ts, str):
            try:
                reg_dt = datetime.fromisoformat(reg_ts.replace("Z", "+00:00"))
                domain_age_days = (datetime.now(timezone.utc) - reg_dt).days
            except ValueError:
                pass

        dnssec_signed = bool((p.get("secureDNS") or {}).get("delegationSigned"))

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            source_url=url,
            data={
                "registrar": sorted(registrars)[0] if registrars else None,
                "rdap_emails": sorted(emails)[:6],
                "domain_age_days": domain_age_days,
                "dnssec_signed": dnssec_signed,
                "status": p.get("status", []),
                "nameservers": ns,
                "events": events,
            },
        )
