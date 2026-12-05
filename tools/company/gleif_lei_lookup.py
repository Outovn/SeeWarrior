"""Deep GLEIF LEI corporate lookup with Level 1 direct-parent and Level 2 ultimate-parent ownership."""

import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


def _fetch_parent_name(url: str | None, config: Dict[str, Any]) -> Dict[str, Any] | None:
    if not url:
        return None
    code, payload, _ = fetch_json(url, config, timeout=7)
    if code != 200 or not isinstance(payload, dict):
        return None
    data = payload.get("data") or {}
    attrs = data.get("attributes") or {}
    ent = attrs.get("entity") or {}
    return {
        "lei": data.get("id"),
        "legal_name": sanitize_external_text(((ent.get("legalName") or {}).get("name") or ""), 120),
        "jurisdiction": ent.get("jurisdiction"),
        "status": ent.get("status"),
    }


class GleifLEILookup(BaseOSINTTool):
    name = "company_gleif_lei"
    category = "company"
    description = "Queries GLEIF LEI registry including HQ address, registration ID, Level 1 direct parent, and Level 2 ultimate parent."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        name = target.strip()
        url = f"https://api.gleif.org/api/v1/lei-records?filter[entity.legalName]={urllib.parse.quote(name)}&page[size]=5"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, name, "skipped", source_url=url)

        code, payload, err = fetch_json(url, config, timeout=10)
        if code != 200 or not isinstance(payload, dict):
            return ToolResult(self.name, self.category, name, "no_data", source_url=url, error=err)

        items = payload.get("data", []) or []
        matches: List[Dict[str, Any]] = []
        for it in items:
            attrs = it.get("attributes") or {}
            ent = attrs.get("entity") or {}
            hq = ent.get("headquartersAddress") or {}
            reg = attrs.get("registration") or {}
            rels = it.get("relationships") or {}

            entry: Dict[str, Any] = {
                "lei": it.get("id"),
                "legal_name": sanitize_external_text(((ent.get("legalName") or {}).get("name") or ""), 120),
                "jurisdiction": ent.get("jurisdiction"),
                "status": ent.get("status"),
                "hq_city": sanitize_external_text(hq.get("city", "") or "", 60),
                "hq_country": hq.get("country"),
                "registration_authority_id": ((ent.get("registeredAs") or "") or (ent.get("registeredAt") or {}).get("id")),
                "initial_registration": reg.get("initialRegistrationDate"),
            }
            if len(matches) == 0:
                dp_link = (((rels.get("direct-parent") or {}).get("links") or {}).get("lei-record"))
                up_link = (((rels.get("ultimate-parent") or {}).get("links") or {}).get("lei-record"))
                dp = _fetch_parent_name(dp_link, config)
                up = _fetch_parent_name(up_link, config)
                if dp:
                    entry["level1_direct_parent"] = dp
                if up:
                    entry["level2_ultimate_parent"] = up
            matches.append(entry)

        return ToolResult(
            self.name,
            self.category,
            name,
            "ok" if matches else "no_data",
            source_url=url,
            data={"matches": matches},
        )
