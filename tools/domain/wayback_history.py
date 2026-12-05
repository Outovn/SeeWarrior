from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class WaybackHistoryLookup(BaseOSINTTool):
    name = "domain_wayback_history"
    category = "domain"
    description = "Queries Wayback CDX API for archived snapshots of a domain."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        url = f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&limit=5"
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, domain, "skipped", source_url=url)
        try:
            resp = requests.get(url, timeout=10)
            if resp.status_code != 200:
                return ToolResult(self.name, self.category, domain, "no_data", source_url=url)
            rows = resp.json()
            snapshots = rows[1:] if len(rows) > 1 else []
            return ToolResult(
                self.name, self.category, domain, "ok" if snapshots else "no_data",
                source_url=url, data={"recent_snapshots": snapshots},
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, domain, "error", source_url=url, error=str(exc))
