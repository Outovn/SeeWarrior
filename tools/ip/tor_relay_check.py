"""Detailed Tor Project Onionoo relay/exit inspector (flags, nickname, AS, bandwidth, contact, family)."""

from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class TorRelayCheck(BaseOSINTTool):
    name = "ip_tor_onionoo_check"
    category = "ip"
    description = "Queries Tor Project Onionoo directory for relay/exit flags, nickname, bandwidth, contact, and family."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        url = f"https://onionoo.torproject.org/details?search={ip}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped", source_url=url)

        code, payload, err = fetch_json(url, config, timeout=8)
        if code != 200 or not isinstance(payload, dict):
            return ToolResult(self.name, self.category, ip, "no_data" if code == 0 else "error", source_url=url, error=err)

        relays = payload.get("relays") or []
        relay_details: List[Dict[str, Any]] = []
        is_exit = False
        for r in relays[:5]:
            flags = r.get("flags") or []
            if "Exit" in flags:
                is_exit = True
            relay_details.append({
                "nickname": sanitize_external_text(r.get("nickname", ""), 60),
                "fingerprint": r.get("fingerprint"),
                "flags": flags,
                "running": r.get("running"),
                "country": r.get("country"),
                "as": r.get("as"),
                "observed_bandwidth_bps": r.get("observed_bandwidth"),
                "contact": sanitize_external_text(r.get("contact", "") or "", 120) or None,
                "last_seen": r.get("last_seen"),
            })

        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok",
            source_url=url,
            data={
                "is_tor_relay": len(relays) > 0,
                "is_tor_exit": is_exit,
                "relay_count": len(relays),
                "relay_details": relay_details,
            },
        )
