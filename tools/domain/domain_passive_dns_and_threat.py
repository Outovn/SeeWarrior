"""Domain passive threat intel (OTX, URLHaus) and historical Wayback interesting URL mining."""

import re
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

INTERESTING_WAYBACK_RE = re.compile(
    r"/(?:api|graphql|swagger|openapi|wp-json|admin|login|dashboard|sitemap|robots\.txt|security\.txt|\.well-known)|\.(?:pdf|xml|json|yaml|csv|txt)(?:\?|$)",
    re.I,
)


class DomainPassiveIntel(BaseOSINTTool):
    name = "domain_passive_intel"
    category = "domain"
    description = "Checks AlienVault OTX threat pulses, URLHaus malware host DB, and Wayback interesting public paths."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        otx_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped", source_url=otx_url)

        data: Dict[str, Any] = {}

        # 1. AlienVault OTX
        c_otx, otx, _ = fetch_json(otx_url, config, timeout=8)
        if c_otx == 200 and isinstance(otx, dict):
            pi = otx.get("pulse_info") or {}
            data["otx_pulse_count"] = pi.get("count", 0)
            pulses = [sanitize_external_text(p.get("name", ""), 100) for p in (pi.get("pulses") or [])[:5] if isinstance(p, dict)]
            if pulses:
                data["threat_matches"] = pulses

        # 2. URLHaus host check
        c_uh, uh, _ = fetch_json(
            "https://urlhaus-api.abuse.ch/v1/host/",
            config,
            method="POST",
            data={"host": domain},
            timeout=8,
        )
        if c_uh == 200 and isinstance(uh, dict):
            qstatus = uh.get("query_status")
            data["urlhaus_status"] = "listed" if qstatus == "ok" and uh.get("url_count", 0) > 0 else "clean"
            if uh.get("url_count"):
                data["urlhaus_url_count"] = uh.get("url_count")

        # 3. LeakIX public domain service/leak index
        c_lx, lx, _ = fetch_json(
            f"https://leakix.net/domain/{domain}",
            config,
            headers={"Accept": "application/json"},
            timeout=8,
        )
        if c_lx == 200 and isinstance(lx, dict):
            svcs = lx.get("Services") or []
            leaks = lx.get("Leaks") or []
            if svcs or leaks:
                data["leakix_services_count"] = len(svcs)
                data["leakix_leaks_count"] = len(leaks)
                if leaks:
                    data.setdefault("threat_matches", []).append(f"LeakIX:{len(leaks)}_public_leaks")

        # 4. Wayback CDX interesting path discovery
        c_wb, wb_rows, _ = fetch_json(
            f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original,statuscode,mimetype&collapse=urlkey&limit=150",
            config,
            timeout=10,
        )
        if c_wb == 200 and isinstance(wb_rows, list) and len(wb_rows) > 1:
            interesting_urls: List[str] = []
            for row in wb_rows[1:]:
                u = str(row[0]) if row else ""
                if INTERESTING_WAYBACK_RE.search(u):
                    interesting_urls.append(sanitize_external_text(u, 180))
            data["wayback_total_sampled"] = len(wb_rows) - 1
            if interesting_urls:
                data["wayback_interesting_urls"] = sorted(set(interesting_urls))[:25]

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok" if data else "no_data",
            source_url=otx_url,
            data=data,
        )
