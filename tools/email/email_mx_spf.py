from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class EmailMXAndSPFCheck(BaseOSINTTool):
    name = "email_mx_spf_check"
    category = "email"
    description = "Checks email domain MX records via Google DoH to identify mail provider."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        if "@" not in target:
            return ToolResult(self.name, self.category, target, "error", error="Missing '@'")
        domain = target.strip().split("@", 1)[1].lower()
        url = f"https://dns.google/resolve?name={domain}&type=MX"
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, target, "skipped", source_url=url)
        try:
            resp = requests.get(url, timeout=8)
            mx = [a.get("data") for a in resp.json().get("Answer", []) if a.get("data")]
            return ToolResult(
                self.name, self.category, target, "ok" if mx else "no_data",
                source_url=url, data={"mx_records": mx},
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, target, "error", source_url=url, error=str(exc))
