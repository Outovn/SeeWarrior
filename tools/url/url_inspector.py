import urllib.parse
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult


class URLInspector(BaseOSINTTool):
    name = "url_structure_inspector"
    category = "url"
    description = "Decomposes URLs, detects Punycode/IDN domains, and builds urlscan/VirusTotal pivots."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        raw = target.strip()
        parsed = urllib.parse.urlparse(raw)
        if not parsed.scheme or not parsed.netloc:
            return ToolResult(self.name, self.category, raw, "error", error="Invalid URL.")
        host = parsed.hostname or ""
        return ToolResult(
            self.name, self.category, raw, "ok",
            data={
                "scheme": parsed.scheme,
                "host": host,
                "port": parsed.port,
                "path": parsed.path,
                "query_params": urllib.parse.parse_qs(parsed.query),
                "is_punycode_idn": "xn--" in host.lower(),
                "urlscan_search": f"https://urlscan.io/search/#{urllib.parse.quote(host)}",
                "wayback_url": f"https://web.archive.org/web/*/{raw}",
            },
        )
