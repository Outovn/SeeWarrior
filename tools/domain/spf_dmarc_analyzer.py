from typing import Any, Dict, List
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class SpfDmarcAnalyzer(BaseOSINTTool):
    name = "domain_spf_dmarc_analyzer"
    category = "domain"
    description = "Inspects SPF and DMARC DNS TXT records via Google DoH for mail infrastructure."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, domain, "skipped")
        spf: List[str] = []
        dmarc: List[str] = []
        try:
            r1 = requests.get("https://dns.google/resolve", params={"name": domain, "type": "TXT"}, timeout=8)
            if r1.status_code == 200:
                spf = [a["data"] for a in r1.json().get("Answer", []) if "v=spf1" in a.get("data", "").lower()]
            r2 = requests.get("https://dns.google/resolve", params={"name": f"_dmarc.{domain}", "type": "TXT"}, timeout=8)
            if r2.status_code == 200:
                dmarc = [a["data"] for a in r2.json().get("Answer", []) if "v=dmarc1" in a.get("data", "").lower()]
            return ToolResult(
                self.name, self.category, domain, "ok" if (spf or dmarc) else "no_data",
                source_url=f"https://dns.google/resolve?name={domain}&type=TXT",
                data={"spf_records": spf, "dmarc_records": dmarc},
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, domain, "error", error=str(exc))
