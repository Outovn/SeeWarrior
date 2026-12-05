"""Deep corporate OSINT: Wikidata/Wikipedia entity resolution, official domain extraction & OpenSanctions."""

import re
import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class CompanyDeepOSINT(BaseOSINTTool):
    name = "company_registry_and_wiki"
    category = "company"
    description = "Queries Wikidata, Wikipedia, and OpenSanctions for corporate summary, official domain, HQ, and sanctions flags."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        name = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, name, "skipped")

        data: Dict[str, Any] = {}

        # 1. Wikidata entity search + P856 official website claim
        c_wd, wd, _ = fetch_json(
            "https://www.wikidata.org/w/api.php",
            config,
            params={"action": "wbsearchentities", "search": name, "language": "en", "format": "json", "limit": 3},
            timeout=8,
        )
        if c_wd == 200 and isinstance(wd, dict):
            hits = wd.get("search") or []
            if hits:
                qid = hits[0].get("id")
                data["wikidata_id"] = qid
                data["wikidata_label"] = sanitize_external_text(hits[0].get("label", ""), 100)
                data["wikidata_description"] = sanitize_external_text(hits[0].get("description", ""), 200)
                if qid:
                    c_ent, ent, _ = fetch_json(
                        f"https://www.wikidata.org/wiki/Special:EntityData/{qid}.json",
                        config,
                        timeout=8,
                    )
                    if c_ent == 200 and isinstance(ent, dict):
                        claims = ((ent.get("entities") or {}).get(qid) or {}).get("claims") or {}
                        p856 = claims.get("P856") or []
                        if p856:
                            site = (((p856[0].get("mainsnak") or {}).get("datavalue") or {}).get("value"))
                            if isinstance(site, str):
                                dom = re.sub(r"^https?://", "", site).split("/", 1)[0].lower()
                                data["official_website"] = sanitize_external_text(site, 160)
                                data["official_domain"] = dom

        # 2. Wikipedia REST summary
        slug = urllib.parse.quote(name.replace(" ", "_"))
        c_wp, wp, _ = fetch_json(f"https://en.wikipedia.org/api/rest_v1/page/summary/{slug}", config, timeout=7)
        if c_wp == 200 and isinstance(wp, dict) and wp.get("extract"):
            data["wikipedia_summary"] = sanitize_external_text(wp["extract"], 400)
            data["wikipedia_url"] = (wp.get("content_urls") or {}).get("desktop", {}).get("page")

        # 3. OpenSanctions public search
        c_os, os_data, _ = fetch_json(
            "https://api.opensanctions.org/search/default",
            config,
            params={"q": name, "limit": 5},
            timeout=8,
        )
        if c_os == 200 and isinstance(os_data, dict):
            results = os_data.get("results") or []
            matches: List[Dict[str, Any]] = []
            for r in results[:5]:
                if r.get("score", 0) >= 0.5:
                    matches.append({
                        "caption": sanitize_external_text(r.get("caption", ""), 100),
                        "schema": r.get("schema"),
                        "datasets": r.get("datasets", [])[:4],
                        "score": round(float(r.get("score", 0)), 2),
                    })
            if matches:
                data["opensanctions_matches"] = matches

        return ToolResult(
            self.name,
            self.category,
            name,
            "ok" if data else "no_data",
            source_url=data.get("wikipedia_url") or f"https://search.gleif.org/#/search/simpleSearch/{urllib.parse.quote(name)}",
            data=data,
        )
