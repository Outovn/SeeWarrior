"""Domain ThreatFox, OpenPhish, AnubisDB/RapidDNS/ThreatMiner passive subs & optional SecurityTrails/VT."""

import re
from typing import Any, Dict, List, Set

from core.http_client import fetch_json, fetch_text, get_api_key
from core.sanitizer import sanitize_external_text, sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class DomainOpenPhishThreatFoxAnubis(BaseOSINTTool):
    name = "domain_openphish_threatfox_anubis"
    category = "domain"
    description = "Checks ThreatFox & OpenPhish feeds, harvests passive subs via AnubisDB/RapidDNS/ThreatMiner, and supports SecurityTrails/VT keys."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped")

        data: Dict[str, Any] = {}
        threat_matches: List[str] = []
        subs: Set[str] = set()
        sources: List[str] = []

        # 1. Abuse.ch ThreatFox domain IoC check
        c_tf, tf, _ = fetch_json(
            "https://threatfox-api.abuse.ch/api/v1/",
            config,
            method="POST",
            json_body={"query": "search_ioc", "search_term": domain},
            timeout=8,
        )
        if c_tf == 200 and isinstance(tf, dict) and tf.get("query_status") == "ok" and tf.get("data"):
            data["threatfox_iocs"] = sanitize_structure(tf["data"][:5])
            threat_matches.append(f"ThreatFox:{len(tf['data'])}_iocs")

        # 2. OpenPhish public community feed
        c_op, op_txt, _, _, _ = fetch_text("https://openphish.com/feed.txt", config, timeout=8, max_bytes=350_000)
        if c_op == 200 and op_txt:
            hits = [
                sanitize_external_text(u, 180)
                for u in op_txt.splitlines()
                if f"://{domain}/" in u.lower() or f".{domain}/" in u.lower()
            ]
            data["openphish_listed"] = bool(hits)
            if hits:
                data["openphish_urls"] = hits[:5]
                threat_matches.append("OpenPhish:active_phishing")

        # 3. AnubisDB passive subdomains (theHarvester donor source)
        c_an, an, _ = fetch_json(f"https://jldc.me/anubis/subdomains/{domain}", config, timeout=8)
        if c_an == 200 and isinstance(an, list) and an:
            sources.append("AnubisDB")
            for h in an[:200]:
                hs = str(h).strip().lower()
                if hs.endswith(domain):
                    subs.add(hs)

        # 4. RapidDNS passive subdomains
        c_rd, rd_html, _, _, _ = fetch_text(f"https://rapiddns.io/subdomain/{domain}?full=1", config, timeout=8, max_bytes=200_000)
        if c_rd == 200 and rd_html:
            found_rd = re.findall(rf"\b(?:[a-z0-9-]+\.)+{re.escape(domain)}\b", rd_html, re.I)
            if found_rd:
                sources.append("RapidDNS")
                subs.update(s.lower() for s in found_rd[:200])

        # 5. ThreatMiner passive subdomains
        c_tm, tm, _ = fetch_json(
            f"https://api.threatminer.org/v2/domain.php?q={domain}&rt=5",
            config,
            timeout=8,
        )
        if c_tm == 200 and isinstance(tm, dict) and tm.get("status_code") == "200":
            res_tm = tm.get("results") or []
            if res_tm:
                sources.append("ThreatMiner")
                for h in res_tm[:150]:
                    hs = str(h).strip().lower()
                    if hs.endswith(domain):
                        subs.add(hs)

        # 6. Optional SecurityTrails / VirusTotal API keys
        st_key = get_api_key(config, "securitytrails")
        if st_key:
            c_st, st, _ = fetch_json(
                f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                config,
                headers={"APIKEY": st_key},
                timeout=8,
            )
            if c_st == 200 and isinstance(st, dict) and st.get("subdomains"):
                sources.append("SecurityTrails")
                subs.update(f"{sub}.{domain}" for sub in st["subdomains"][:200])

        vt_key = get_api_key(config, "virustotal")
        if vt_key:
            c_vt, vt, _ = fetch_json(
                f"https://www.virustotal.com/api/v3/domains/{domain}",
                config,
                headers={"x-apikey": vt_key},
                timeout=8,
            )
            if c_vt == 200 and isinstance(vt, dict):
                stats = (((vt.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
                data["virustotal_stats"] = stats
                if stats.get("malicious", 0) > 0:
                    threat_matches.append(f"VirusTotal:{stats['malicious']}_malicious")

        if subs:
            data["subdomains"] = sorted(subs)[:80]
            data["passive_sources"] = sources
        if threat_matches:
            data["threat_matches"] = sorted(set(threat_matches))

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok" if data else "no_data",
            source_url=f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{domain}",
            data=data,
        )
