"""IP threat-intel across Abuse.ch ThreatFox, URLhaus, SSLBL, BGPView & optional Shodan/VirusTotal."""

from typing import Any, Dict, List

from core.http_client import fetch_json, fetch_text, get_api_key
from core.sanitizer import sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class IPThreatFoxSSLBLUrlhaus(BaseOSINTTool):
    name = "ip_threatfox_sslbl_urlhaus"
    category = "ip"
    description = "Queries Abuse.ch ThreatFox, URLhaus, SSL Blacklist (SSLBL), BGPView, and optional Shodan/VT keys."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped")

        data: Dict[str, Any] = {}
        threat_matches: List[str] = []

        # 1. Abuse.ch ThreatFox IoC lookup
        c_tf, tf, _ = fetch_json(
            "https://threatfox-api.abuse.ch/api/v1/",
            config,
            method="POST",
            json_body={"query": "search_ioc", "search_term": ip},
            timeout=8,
        )
        if c_tf == 200 and isinstance(tf, dict) and tf.get("query_status") == "ok" and tf.get("data"):
            iocs = sanitize_structure(tf["data"][:5])
            data["threatfox_iocs"] = iocs
            for ioc in iocs:
                mal = ioc.get("malware_printable") or ioc.get("threat_type") or "IOC"
                threat_matches.append(f"ThreatFox:{mal}")

        # 2. Abuse.ch URLhaus host lookup
        c_uh, uh, _ = fetch_json(
            "https://urlhaus-api.abuse.ch/v1/host/",
            config,
            method="POST",
            data={"host": ip},
            timeout=8,
        )
        if c_uh == 200 and isinstance(uh, dict) and uh.get("query_status") == "ok" and uh.get("url_count", 0) > 0:
            data["urlhaus_status"] = "listed"
            data["urlhaus_url_count"] = uh.get("url_count")
            threat_matches.append(f"URLhaus:{uh.get('url_count')}_urls")

        # 3. Abuse.ch SSL Blacklist (SSLBL) C2 IP check
        c_ssl, ssl_txt, _, _, _ = fetch_text(
            "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
            config,
            timeout=8,
            max_bytes=200_000,
        )
        if c_ssl == 200 and ssl_txt:
            listed = any(line.strip() == ip for line in ssl_txt.splitlines() if line and not line.startswith("#"))
            data["abusech_sslbl_listed"] = listed
            if listed:
                threat_matches.append("Abuse.ch_SSLBL:C2_IP")

        # 4. BGPView IP prefix/IXP/RIR enrichment
        c_bv, bv, _ = fetch_json(f"https://api.bgpview.io/ip/{ip}", config, timeout=8)
        if c_bv == 200 and isinstance(bv, dict) and bv.get("status") == "ok":
            bdata = sanitize_structure(bv.get("data") or {})
            rir = (bdata.get("rir_allocation") or {}).get("rir_name")
            if rir:
                data["bgpview_rir"] = rir
            if bdata.get("ptr_record"):
                data["bgpview_ptr"] = bdata["ptr_record"]

        # 5. Optional Shodan API key enrichment
        shodan_key = get_api_key(config, "shodan")
        if shodan_key:
            c_sh, sh, _ = fetch_json(f"https://api.shodan.io/shodan/host/{ip}?key={shodan_key}", config, timeout=9)
            if c_sh == 200 and isinstance(sh, dict):
                data["shodan_org"] = sanitize_structure(sh.get("org"))
                data["shodan_os"] = sanitize_structure(sh.get("os"))
                data["shodan_ports"] = sh.get("ports", [])

        # 6. Optional VirusTotal API v3 enrichment
        vt_key = get_api_key(config, "virustotal")
        if vt_key:
            c_vt, vt, _ = fetch_json(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                config,
                headers={"x-apikey": vt_key},
                timeout=9,
            )
            if c_vt == 200 and isinstance(vt, dict):
                stats = (((vt.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
                data["virustotal_stats"] = stats
                if stats.get("malicious", 0) > 0:
                    threat_matches.append(f"VirusTotal:{stats['malicious']}_malicious")

        if threat_matches:
            data["threat_matches"] = sorted(set(threat_matches))

        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok" if data else "no_data",
            source_url=f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{ip}",
            data=data,
        )
