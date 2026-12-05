import re
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class RipeASNLookup(BaseOSINTTool):
    name = "asn_ripe_lookup"
    category = "asn"
    description = "Queries RIPEstat for ASN holder, announced prefixes, and routing overview."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        asn = target.strip().upper()
        if not asn.startswith("AS"):
            digits = re.sub(r"\D", "", asn)
            asn = f"AS{digits}"
        url = f"https://stat.ripe.net/data/as-overview/data.json?resource={asn}"
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, asn, "skipped", source_url=url)
        try:
            resp = requests.get(url, timeout=10)
            if resp.status_code != 200:
                return ToolResult(self.name, self.category, asn, "no_data", source_url=url)
            d = resp.json().get("data", {})
            return ToolResult(
                self.name, self.category, asn, "ok", source_url=url,
                data={"holder": d.get("holder"), "announced": d.get("announced"), "block": d.get("block")},
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, asn, "error", source_url=url, error=str(exc))
