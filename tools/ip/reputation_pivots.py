"""Live IP reputation: GreyNoise Community API (RIOT/noise), StopForumSpam & Blocklist.de check."""

from typing import Any, Dict, List

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class IPReputationPivots(BaseOSINTTool):
    name = "ip_reputation_pivots"
    category = "ip"
    description = "Queries GreyNoise Community API (noise/RIOT), StopForumSpam, and Blocklist.de SSH/mail abuse lists."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        pivots = {
            "shodan": f"https://www.shodan.io/host/{ip}",
            "censys": f"https://search.censys.io/hosts/{ip}",
            "abuseipdb": f"https://www.abuseipdb.com/check/{ip}",
            "virustotal": f"https://www.virustotal.com/gui/ip-address/{ip}",
            "greynoise": f"https://viz.greynoise.io/ip/{ip}",
            "bgpview": f"https://bgpview.io/ip/{ip}",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "ok", data={"pivot_urls": pivots})

        data: Dict[str, Any] = {"pivot_urls": pivots}
        threat_matches: List[str] = []

        # 1. GreyNoise Community API (free, no key needed for moderate use)
        gn_url = f"https://api.greynoise.io/v3/community/{ip}"
        c_gn, gn, _ = fetch_json(gn_url, config, timeout=8)
        if c_gn == 200 and isinstance(gn, dict):
            data["greynoise_noise_scanner"] = bool(gn.get("noise"))
            data["greynoise_riot_benign"] = bool(gn.get("riot"))
            data["greynoise_classification"] = gn.get("classification")
            data["greynoise_actor_name"] = sanitize_external_text(gn.get("name", "") or "", 80) or None
            data["greynoise_last_seen"] = gn.get("last_seen")
            if gn.get("classification") == "malicious":
                threat_matches.append(f"GreyNoise:malicious ({gn.get('name', 'scanner')})")

        # 2. StopForumSpam IP check
        c_sfs, sfs, _ = fetch_json(
            f"https://api.stopforumspam.org/api?ip={ip}&json",
            config,
            timeout=7,
        )
        if c_sfs == 200 and isinstance(sfs, dict) and sfs.get("success"):
            ip_sfs = sfs.get("ip") or {}
            appears = bool(ip_sfs.get("appears"))
            data["stopforumspam_listed"] = appears
            if appears:
                data["stopforumspam_frequency"] = ip_sfs.get("frequency")
                data["stopforumspam_confidence"] = ip_sfs.get("confidence")
                threat_matches.append(f"StopForumSpam:freq_{ip_sfs.get('frequency', 0)}")

        # 3. Blocklist.de live IP check
        c_bl, bl_txt, _, _, _ = fetch_text(
            f"https://api.blocklist.de/api.php?ip={ip}",
            config,
            timeout=6,
            max_bytes=4096,
        )
        if c_bl == 200 and bl_txt:
            if "attacks:" in bl_txt.lower():
                data["blocklist_de_summary"] = sanitize_external_text(bl_txt, 140)
                if "attacks: 0" not in bl_txt.lower():
                    threat_matches.append("Blocklist.de:active_attacks")

        if threat_matches:
            data["threat_matches"] = threat_matches

        return ToolResult(self.name, self.category, ip, "ok", source_url=gn_url, data=data)
