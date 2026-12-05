from typing import Any, Dict, List
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class CaaAndBimiCheck(BaseOSINTTool):
    name = "domain_caa_bimi_check"
    category = "domain"
    description = "Checks CAA and BIMI DNS records via Google DoH."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, domain, "skipped")
        caa: List[str] = []
        bimi: List[str] = []
        try:
            r1 = requests.get("https://dns.google/resolve", params={"name": domain, "type": "CAA"}, timeout=8)
            if r1.status_code == 200:
                caa = [a["data"] for a in r1.json().get("Answer", []) if a.get("data")]
            r2 = requests.get("https://dns.google/resolve", params={"name": f"default._bimi.{domain}", "type": "TXT"}, timeout=8)
            if r2.status_code == 200:
                bimi = [a["data"] for a in r2.json().get("Answer", []) if a.get("data")]
            return ToolResult(
                self.name, self.category, domain, "ok" if (caa or bimi) else "no_data",
                source_url=f"https://dns.google/resolve?name={domain}&type=CAA",
                data={"caa_records": caa, "bimi_records": bimi},
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, domain, "error", error=str(exc))
