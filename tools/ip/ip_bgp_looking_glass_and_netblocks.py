"""RIPEstat WHOIS netblock/maintainer, 180-day BGP routing history & PeeringDB IXP PoP presence."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Set

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class IPBGPHistoryIXPWhois(BaseOSINTTool):
    name = "ip_bgp_history_ixp_whois"
    category = "ip"
    description = "Queries RIPEstat WHOIS netblock/maintainer, 180-day BGP origin-ASN history & PeeringDB IXP PoP cities."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped")

        data: Dict[str, Any] = {}

        # 1. RIPEstat WHOIS (RIR authoritative netblock metadata across RIPE/ARIN/APNIC/LACNIC/AFRINIC)
        whois_url = f"https://stat.ripe.net/data/whois/data.json?resource={ip}"
        c_wh, wh, err = fetch_json(whois_url, config, timeout=9)
        if c_wh == 200 and isinstance(wh, dict):
            records = (wh.get("data") or {}).get("records") or []
            net_fields: Dict[str, List[str]] = {}
            want_keys = {"inetnum", "netrange", "netname", "org-name", "orgname", "descr", "mnt-by", "country", "last-modified"}
            for rec in records[:4]:
                for item in rec:
                    if isinstance(item, dict):
                        k = str(item.get("key", "")).lower()
                        v = sanitize_external_text(str(item.get("value", "")), 140)
                        if k in want_keys and v:
                            lst = net_fields.setdefault(k, [])
                            if v not in lst and len(lst) < 5:
                                lst.append(v)
            if net_fields:
                data["rir_whois"] = net_fields

        # 2. RIPEstat 180-day BGP Routing History (detects origin ASN changes / migrations / hijacks)
        start_iso = (datetime.now(timezone.utc) - timedelta(days=180)).strftime("%Y-%m-%dT%H:%M:%SZ")
        c_rh, rh, _ = fetch_json(
            f"https://stat.ripe.net/data/routing-history/data.json?resource={ip}&starttime={start_iso}",
            config,
            timeout=9,
        )
        primary_asn_num = ""
        if c_rh == 200 and isinstance(rh, dict):
            by_origin = (rh.get("data") or {}).get("by_origin") or []
            origins_seen: List[Dict[str, Any]] = []
            for orig in by_origin[:8]:
                asn_val = str(orig.get("origin", "")).strip()
                if asn_val and not primary_asn_num:
                    primary_asn_num = asn_val.lstrip("AS")
                prefixes = [p.get("prefix") for p in (orig.get("prefixes") or [])[:4] if isinstance(p, dict)]
                timelines = []
                for p in (orig.get("prefixes") or [])[:2]:
                    for tl in (p.get("timelines") or [])[:2]:
                        timelines.append(f"{tl.get('starttime', '')[:10]}..{tl.get('endtime', '')[:10]}")
                origins_seen.append({
                    "asn": f"AS{asn_val.lstrip('AS')}",
                    "prefixes": prefixes,
                    "windows": timelines[:3],
                })
            if origins_seen:
                data["bgp_180d_origins"] = origins_seen
                data["bgp_multi_origin_180d"] = len(origins_seen) > 1

        # 3. PeeringDB IXP PoPs (reveals physical Internet Exchange cities where this ASN peers)
        if primary_asn_num and primary_asn_num.isdigit():
            c_ix, ix, _ = fetch_json(
                f"https://www.peeringdb.com/api/netixlan?asn={primary_asn_num}",
                config,
                timeout=8,
            )
            if c_ix == 200 and isinstance(ix, dict) and ix.get("data"):
                ixps: Set[str] = set()
                for row in ix["data"][:40]:
                    nm = sanitize_external_text(str(row.get("name", "")), 80)
                    if nm:
                        ixps.add(nm)
                if ixps:
                    data["peeringdb_ixp_pops"] = sorted(ixps)[:20]
                    data["peeringdb_ixp_count"] = len(ixps)

        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok" if data else "no_data",
            source_url=whois_url,
            data=data,
            error=err if not data else "",
        )
