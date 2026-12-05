"""SANS Internet Storm Center (ISC) DShield IP attack telemetry & PeeringDB/BGPView context."""

from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class IPISCSansAndBlocklists(BaseOSINTTool):
    name = "ip_isc_sans_and_blocklists"
    category = "ip"
    description = "Queries SANS ISC DShield public API for attack reports, target counts, and threat feeds."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        url = f"https://isc.sans.edu/api/ip/{ip}?json"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped", source_url=url)

        code, payload, err = fetch_json(url, config, timeout=8)
        if code != 200 or not isinstance(payload, dict):
            return ToolResult(self.name, self.category, ip, "no_data", source_url=url, error=err)

        ip_info = sanitize_structure(payload.get("ip") or {})
        if not ip_info:
            return ToolResult(self.name, self.category, ip, "no_data", source_url=url)

        count = int(ip_info.get("count") or 0)
        attacks = int(ip_info.get("attacks") or 0)
        data: Dict[str, Any] = {
            "dshield_reports_count": count,
            "dshield_targets_attacked": attacks,
            "dshield_mindate": ip_info.get("mindate"),
            "dshield_maxdate": ip_info.get("maxdate"),
            "dshield_threatfeeds": ip_info.get("threatfeeds"),
            "asname": ip_info.get("asname"),
            "ascountry": ip_info.get("ascountry"),
        }
        if count > 0 or attacks > 0:
            data["threat_matches"] = [f"SANS_ISC:{count}_reports_{attacks}_targets"]

        return ToolResult(self.name, self.category, ip, "ok", source_url=url, data=data)
