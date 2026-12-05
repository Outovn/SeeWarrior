"""Deep ASN intelligence: announced prefixes, upstream/customer neighbours & PeeringDB NOC/IXP profile."""

import re
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class ASNDeepPeeringIntel(BaseOSINTTool):
    name = "asn_prefixes_neighbours_peeringdb"
    category = "asn"
    description = "Queries RIPEstat announced prefixes + ASN neighbours and PeeringDB NOC/website/IXP metadata."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        m = re.match(r"^(?:AS)?(\d{1,7})$", target.strip(), re.I)
        if not m:
            return ToolResult(self.name, self.category, target, "error", error="Expected ASN like AS13335.")
        asn_num = m.group(1)
        asn_str = f"AS{asn_num}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, asn_str, "skipped")

        data: Dict[str, Any] = {"asn": asn_str}

        # 1. Announced IPv4/IPv6 prefixes
        c_pr, pr, _ = fetch_json(
            f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn_str}",
            config,
            timeout=9,
        )
        if c_pr == 200 and isinstance(pr, dict):
            prefixes = [p.get("prefix") for p in ((pr.get("data") or {}).get("prefixes") or []) if isinstance(p, dict)]
            data["announced_prefixes_count"] = len(prefixes)
            data["announced_prefixes_sample"] = prefixes[:20]

        # 2. Upstream & downstream neighbours
        c_nb, nb, _ = fetch_json(
            f"https://stat.ripe.net/data/asn-neighbours/data.json?resource={asn_str}",
            config,
            timeout=9,
        )
        if c_nb == 200 and isinstance(nb, dict):
            up: List[str] = []
            down: List[str] = []
            for n in (nb.get("data") or {}).get("neighbours", []):
                if not isinstance(n, dict):
                    continue
                if n.get("type") == "left":
                    up.append(f"AS{n.get('asn')}")
                elif n.get("type") == "right":
                    down.append(f"AS{n.get('asn')}")
            data["upstream_asns"] = up[:15]
            data["downstream_customer_asns"] = down[:15]

        # 3. PeeringDB network profile (official website, traffic scale, org type)
        c_pdb, pdb, _ = fetch_json(
            f"https://www.peeringdb.com/api/net?asn={asn_num}",
            config,
            timeout=8,
        )
        if c_pdb == 200 and isinstance(pdb, dict) and pdb.get("data"):
            net = pdb["data"][0]
            site = sanitize_external_text(net.get("website", ""), 140)
            data["peeringdb_name"] = sanitize_external_text(net.get("name", ""), 100)
            data["peeringdb_org_type"] = net.get("info_type")
            data["peeringdb_traffic_scale"] = net.get("info_traffic")
            data["peeringdb_website"] = site or None
            if site and "." in site:
                dom = site.replace("https://", "").replace("http://", "").split("/", 1)[0].lower()
                data["discovered_pivots"] = [{"category": "domain", "target": dom, "reason": "peeringdb_website"}]

        return ToolResult(
            self.name,
            self.category,
            asn_str,
            "ok",
            source_url=f"https://www.peeringdb.com/asn/{asn_num}",
            data=data,
        )
