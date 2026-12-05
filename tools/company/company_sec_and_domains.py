"""Corporate Certificate Transparency Org search (crt.sh/?O=...) & SEC EDGAR public filings."""

import urllib.parse
from typing import Any, Dict, List, Set

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class CompanySecEdgarAndCrtSh(BaseOSINTTool):
    name = "company_sec_edgar_and_crtsh"
    category = "company"
    description = "Discovers company domains via crt.sh Organization TLS certs (O=) and searches SEC EDGAR public filings."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        name = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, name, "skipped")

        data: Dict[str, Any] = {}

        # 1. crt.sh Organization (O=) search -> uncovers non-obvious domains owned by the company!
        crt_url = f"https://crt.sh/?O={urllib.parse.quote(name)}&output=json"
        c_crt, crt_rows, _ = fetch_json(crt_url, config, timeout=12)
        if c_crt == 200 and isinstance(crt_rows, list) and crt_rows:
            domains: Set[str] = set()
            for row in crt_rows[:250]:
                for nv in str(row.get("name_value", "")).splitlines():
                    d = nv.strip().lower().lstrip("*.")
                    if "." in d and " " not in d:
                        parts = d.split(".")
                        domains.add(".".join(parts[-2:]) if len(parts) >= 2 else d)
            if domains:
                sorted_doms = sorted(domains)[:30]
                data["crtsh_org_domains"] = sorted_doms
                data["discovered_pivots"] = [
                    {"category": "domain", "target": d, "reason": "crtsh_org_tls_cert"}
                    for d in sorted_doms[:3]
                ]

        # 2. SEC EDGAR full-text search (User-Agent required by SEC guidelines)
        edgar_headers = {"User-Agent": "SeeWarrior-OSINT-Research/1.0 (public-research@example.org)"}
        c_sec, sec_json, _ = fetch_json(
            "https://efts.sec.gov/LATEST/search-index",
            config,
            params={"q": f'"{name}"', "forms": "10-K,10-Q,8-K"},
            headers=edgar_headers,
            timeout=9,
        )
        if c_sec == 200 and isinstance(sec_json, dict):
            hits = ((sec_json.get("hits") or {}).get("hits") or [])
            if hits:
                filings: List[Dict[str, Any]] = []
                for h in hits[:5]:
                    src = h.get("_source") or {}
                    filings.append({
                        "entity": sanitize_external_text(", ".join(src.get("display_names", [])[:2]), 100),
                        "form": src.get("form"),
                        "file_date": src.get("file_date"),
                    })
                data["sec_edgar_filings"] = filings

        return ToolResult(
            self.name,
            self.category,
            name,
            "ok" if data else "no_data",
            source_url=crt_url,
            data=data,
        )
