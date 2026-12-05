"""Multi-source IP threat intel: AlienVault OTX, ipwho.is VPN/proxy check, RIPEstat abuse/RPKI & Spamhaus DNSBL."""

import re
from typing import Any, Dict, List

from core.http_client import doh_resolve, fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class IPThreatAndProxyIntel(BaseOSINTTool):
    name = "ip_threat_proxy_intel"
    category = "ip"
    description = "Checks AlienVault OTX threat pulses, VPN/proxy/hosting flags, RIPE abuse contact, and Spamhaus ZEN DNSBL."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped")

        data: Dict[str, Any] = {}

        # 1. ipwho.is security / proxy / hosting / ASN metadata (fetch before OTX threshold decision)
        is_hosting = False
        c_who, who, _ = fetch_json(f"https://ipwho.is/{ip}", config, timeout=8)
        if c_who == 200 and isinstance(who, dict) and who.get("success", True):
            sec = who.get("security") or {}
            conn = who.get("connection") or {}
            data["country"] = who.get("country")
            data["isp"] = sanitize_external_text(conn.get("isp", ""), 100) or None
            data["org"] = sanitize_external_text(conn.get("org", ""), 100) or None
            if sec:
                is_hosting = bool(sec.get("hosting"))
                data["is_cloud_hosting"] = is_hosting
                data["is_proxy_or_vpn"] = bool(sec.get("proxy") or sec.get("vpn") or sec.get("tor"))
                data["security_flags"] = {k: v for k, v in sec.items() if v}

        # 2. AlienVault OTX public indicator general (suppress noisy 1-4 pulse hits on shared cloud hosting IPs)
        otx_url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
        c_otx, otx, _ = fetch_json(otx_url, config, timeout=8)
        if c_otx == 200 and isinstance(otx, dict):
            pulse_info = otx.get("pulse_info") or {}
            pulse_cnt = int(pulse_info.get("count", 0) or 0)
            pulses = [
                sanitize_external_text(p.get("name", ""), 100)
                for p in (pulse_info.get("pulses") or [])[:6]
                if isinstance(p, dict)
            ]
            data["otx_pulse_count"] = pulse_cnt
            data["otx_pulses"] = pulses
            data["otx_reputation"] = otx.get("reputation")
            if pulse_cnt > 0 and (not is_hosting or pulse_cnt >= 10):
                data["threat_matches"] = pulses

        # 3. RIPEstat abuse contact finder
        c_ab, ab, _ = fetch_json(
            f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={ip}",
            config,
            timeout=8,
        )
        if c_ab == 200 and isinstance(ab, dict):
            ab_data = ab.get("data") or {}
            contacts = ab_data.get("abuse_contacts") or []
            if contacts:
                data["abuse_contacts"] = contacts

        # 4. LeakIX public host service/leak check
        c_lx, lx, _ = fetch_json(
            f"https://leakix.net/host/{ip}",
            config,
            headers={"Accept": "application/json"},
            timeout=8,
        )
        if c_lx == 200 and isinstance(lx, dict):
            svcs = lx.get("Services") or []
            leaks = lx.get("Leaks") or []
            if svcs or leaks:
                data["leakix_services_count"] = len(svcs)
                data["leakix_leaks_count"] = len(leaks)
                if leaks:
                    data.setdefault("threat_matches", []).append(f"LeakIX:{len(leaks)}_leaks")

        # 5. Spamhaus ZEN DNSBL via DoH (IPv4 only)
        if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", ip):
            rev = ".".join(reversed(ip.split(".")))
            dnsbl_ans = doh_resolve(f"{rev}.zen.spamhaus.org", "A", config)
            codes: List[str] = [str(a.get("data", "")) for a in dnsbl_ans if str(a.get("data", "")).startswith("127.0.0.")]
            data["spamhaus_zen_listed"] = bool(codes)
            if codes:
                data["spamhaus_return_codes"] = codes

        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok" if data else "no_data",
            source_url=otx_url,
            data=data,
        )
