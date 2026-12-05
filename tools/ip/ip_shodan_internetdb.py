"""Shodan InternetDB passive IP port, service CPE, hostname, tag & CVE lookup (zero API key)."""

from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class IPShodanInternetDB(BaseOSINTTool):
    name = "ip_internetdb_ports_cves"
    category = "ip"
    description = "Queries Shodan InternetDB for open ports, hostnames, CPEs, tags, and known CVEs."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        url = f"https://internetdb.shodan.io/{ip}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped", source_url=url)

        code, data, err = fetch_json(url, config, timeout=8)
        if code == 404:
            return ToolResult(self.name, self.category, ip, "no_data", source_url=url)
        if code != 200 or not isinstance(data, dict):
            return ToolResult(self.name, self.category, ip, "error" if err else "no_data", source_url=url, error=err)

        clean = sanitize_structure(data)
        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok",
            source_url=url,
            data={
                "open_ports": clean.get("ports", []),
                "hostnames": clean.get("hostnames", []),
                "cpes": clean.get("cpes", []),
                "tags": clean.get("tags", []),
                "vulns": clean.get("vulns", []),
            },
        )
