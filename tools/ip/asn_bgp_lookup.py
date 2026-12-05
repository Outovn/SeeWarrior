from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class IPAsnBgpLookup(BaseOSINTTool):
    name = "ip_asn_bgp_lookup"
    category = "ip"
    description = "Queries RIPEstat public API for announced BGP prefix and originating ASN(s)."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        url = f"https://stat.ripe.net/data/network-info/data.json?resource={target.strip()}"
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, target, "skipped", source_url=url)
        try:
            resp = requests.get(url, timeout=config.get("request_timeout_sec", 10))
            if resp.status_code != 200:
                return ToolResult(self.name, self.category, target, "no_data", source_url=url)
            data = resp.json().get("data", {})
            return ToolResult(
                self.name, self.category, target, "ok", source_url=url,
                data={"asns": data.get("asns", []), "prefix": data.get("prefix")},
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, target, "error", source_url=url, error=str(exc))
