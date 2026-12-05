from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class DomainDoHResolver(BaseOSINTTool):
    name = "domain_doh_dns"
    category = "domain"
    description = "Queries Google Public DNS-over-HTTPS for A, AAAA, MX, NS, and TXT records."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        base = "https://dns.google/resolve"
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, domain, "skipped", source_url=f"{base}?name={domain}")
        records: Dict[str, list] = {}
        try:
            for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
                resp = requests.get(base, params={"name": domain, "type": rtype}, timeout=8)
                if resp.status_code == 200:
                    records[rtype] = [a.get("data") for a in resp.json().get("Answer", []) if a.get("data")]
            return ToolResult(
                self.name, self.category, domain,
                "ok" if any(records.values()) else "no_data",
                source_url=f"{base}?name={domain}", data=records,
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, domain, "error", source_url=base, error=str(exc))
