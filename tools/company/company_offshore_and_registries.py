"""Corporate investigative datasets: OCCRP Aleph, UK Companies House, OpenCorporates, ICIJ & Patent pivots."""

import base64
import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json, get_api_key
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class CompanyOffshoreAndRegistries(BaseOSINTTool):
    name = "company_aleph_icij_uk_patents"
    category = "company"
    description = "Queries OCCRP Aleph investigative datasets, optional UK Companies House/OpenCorporates keys, and builds ICIJ/OFAC/patent pivots."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        name = target.strip()
        q = urllib.parse.quote(name)
        pivots = {
            "icij_offshore_leaks": f"https://offshoreleaks.icij.org/search?q={q}",
            "occrp_aleph": f"https://aleph.occrp.org/search?q={q}",
            "uk_companies_house": f"https://find-and-update.company-information.service.gov.uk/search?q={q}",
            "ofac_sanctions": "https://sanctionssearch.ofac.treas.gov/",
            "eu_sanctions_map": "https://www.sanctionsmap.eu/",
            "google_patents": f"https://patents.google.com/?assignee={q}",
            "lens_org_patents": f"https://www.lens.org/lens/search/patent/list?q={q}",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, name, "ok", data={"registry_pivots": pivots})

        data: Dict[str, Any] = {"registry_pivots": pivots}

        # 1. OCCRP Aleph public API (entities across leaks, registries, procurement)
        c_al, al, _ = fetch_json(
            "https://aleph.occrp.org/api/2/entities",
            config,
            params={"q": name, "limit": 5},
            timeout=9,
        )
        if c_al == 200 and isinstance(al, dict) and al.get("results"):
            data["occrp_aleph_hits"] = [
                {
                    "caption": sanitize_external_text(r.get("caption", ""), 100),
                    "schema": r.get("schema"),
                    "collection": sanitize_external_text(((r.get("collection") or {}).get("label") or ""), 80),
                }
                for r in al["results"][:5]
                if isinstance(r, dict)
            ]

        # 2. Optional UK Companies House API
        uk_key = get_api_key(config, "uk_companies_house")
        if uk_key:
            auth_tok = base64.b64encode(f"{uk_key}:".encode("utf-8")).decode("ascii")
            c_uk, uk, _ = fetch_json(
                "https://api.company-information.service.gov.uk/search/companies",
                config,
                params={"q": name, "items_per_page": 5},
                headers={"Authorization": f"Basic {auth_tok}"},
                timeout=8,
            )
            if c_uk == 200 and isinstance(uk, dict) and uk.get("items"):
                data["uk_companies_house_hits"] = [
                    {
                        "title": sanitize_external_text(it.get("title", ""), 100),
                        "company_number": it.get("company_number"),
                        "status": it.get("company_status"),
                        "address": sanitize_external_text(it.get("address_snippet", ""), 120),
                    }
                    for it in uk["items"][:5]
                ]

        # 3. Optional OpenCorporates API
        oc_key = get_api_key(config, "opencorporates")
        if oc_key:
            c_oc, oc, _ = fetch_json(
                "https://api.opencorporates.com/v0.4/companies/search",
                config,
                params={"q": name, "api_token": oc_key, "per_page": 5},
                timeout=8,
            )
            if c_oc == 200 and isinstance(oc, dict):
                comps = (((oc.get("results") or {}).get("companies")) or [])
                if comps:
                    data["opencorporates_hits"] = [
                        {
                            "name": sanitize_external_text((c.get("company") or {}).get("name", ""), 100),
                            "jurisdiction": (c.get("company") or {}).get("jurisdiction_code"),
                            "number": (c.get("company") or {}).get("company_number"),
                        }
                        for c in comps[:5]
                    ]

        return ToolResult(self.name, self.category, name, "ok", data=data)
