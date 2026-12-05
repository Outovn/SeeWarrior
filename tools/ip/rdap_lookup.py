"""Deep RDAP IP lookup extracting CIDR, org, abuse contact emails, RIR & allocation dates."""

from typing import Any, Dict, List, Set

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


def _extract_rdap_entities(entities: List[Dict[str, Any]], orgs: Set[str], emails: Set[str]) -> None:
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        roles = ent.get("roles") or []
        vcard = (ent.get("vcardArray") or [None, []])[1]
        for item in vcard if isinstance(vcard, list) else []:
            if not isinstance(item, list) or len(item) < 4:
                continue
            prop = str(item[0]).lower()
            val = sanitize_external_text(str(item[3]), 120)
            if prop == "fn" and val:
                orgs.add(val)
            elif prop == "email" and "@" in val:
                emails.add(val.lower())
        if ent.get("entities"):
            _extract_rdap_entities(ent["entities"], orgs, emails)


class IPRDAPLookup(BaseOSINTTool):
    name = "ip_rdap_lookup"
    category = "ip"
    description = "Queries RDAP for netname, CIDR, organization, abuse emails, and registration/change dates."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        url = f"https://rdap.org/ip/{ip}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped", source_url=url)

        code, payload, err = fetch_json(url, config, timeout=10)
        if code != 200 or not isinstance(payload, dict):
            return ToolResult(self.name, self.category, ip, "no_data" if code in (404, 0) else "error", source_url=url, error=err)

        orgs: Set[str] = set()
        emails: Set[str] = set()
        _extract_rdap_entities(payload.get("entities") or [], orgs, emails)

        cidrs = [
            f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}"
            for c in (payload.get("cidr0_cidrs") or [])
            if isinstance(c, dict)
        ]
        events = {e.get("eventAction"): e.get("eventDate") for e in (payload.get("events") or []) if isinstance(e, dict)}

        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok",
            source_url=url,
            data={
                "name": sanitize_external_text(payload.get("name", "") or "", 100) or None,
                "handle": payload.get("handle"),
                "country": payload.get("country"),
                "cidrs": cidrs,
                "start_address": payload.get("startAddress"),
                "end_address": payload.get("endAddress"),
                "organizations": sorted(orgs)[:8],
                "abuse_or_contact_emails": sorted(emails)[:6],
                "events": events,
            },
        )
