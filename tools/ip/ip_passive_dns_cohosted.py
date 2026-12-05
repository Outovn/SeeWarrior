"""Co-hosted / reverse-IP passive DNS domain discovery via AlienVault OTX & HackerTarget."""

from typing import Any, Dict, Set

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class IPPassiveDNSCohosted(BaseOSINTTool):
    name = "ip_cohosted_domains"
    category = "ip"
    description = "Discovers domains historically or currently hosted on the same IP via OTX Passive DNS & HackerTarget."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped")

        domains: Set[str] = set()
        sources: list[str] = []

        # 1. AlienVault OTX Passive DNS
        otx_url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/passive_dns"
        code, otx, _ = fetch_json(otx_url, config, timeout=8)
        if code == 200 and isinstance(otx, dict):
            rows = otx.get("passive_dns") or []
            if rows:
                sources.append("OTX PassiveDNS")
            for row in rows[:100]:
                h = sanitize_external_text(str(row.get("hostname", "")), 120).lower().lstrip("*.")
                if h and "." in h and not h[0].isdigit():
                    domains.add(h)

        # 2. HackerTarget reverse IP lookup (free public endpoint)
        ht_url = f"https://api.hackertarget.com/reverseiplookup/?q={ip}"
        code2, body, _, _, _ = fetch_text(ht_url, config, timeout=8, max_bytes=80_000)
        if code2 == 200 and body and not body.startswith(("error ", "API count exceeded", "No DNS A records")):
            sources.append("HackerTarget ReverseIP")
            for line in body.splitlines()[:100]:
                h = sanitize_external_text(line, 120).lower().strip()
                if h and "." in h and " " not in h:
                    domains.add(h)

        sorted_doms = sorted(domains)
        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok" if sorted_doms else "no_data",
            source_url=otx_url,
            data={
                "cohosted_domains": sorted_doms[:50],
                "total_cohosted_found": len(sorted_doms),
                "sources": sources,
            },
        )
