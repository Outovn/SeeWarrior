"""RIPEstat BGP prefix overview, RPKI ROA hijack-risk check, and ASN upstream/peer neighbours."""

from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class IPBgpPeersAndRPKI(BaseOSINTTool):
    name = "ip_bgp_peers_rpki_history"
    category = "ip"
    description = "Checks RPKI ROA validity (BGP hijack detection) and ASN upstream/peer neighbours via RIPEstat."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped")

        url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}"
        c_ov, ov, err = fetch_json(url, config, timeout=8)
        if c_ov != 200 or not isinstance(ov, dict):
            return ToolResult(self.name, self.category, ip, "no_data", source_url=url, error=err)

        ov_data = ov.get("data") or {}
        prefix = ov_data.get("resource")
        asns = [a.get("asn") for a in (ov_data.get("asns") or []) if isinstance(a, dict) and a.get("asn")]
        holders = [sanitize_external_text(a.get("holder", ""), 100) for a in (ov_data.get("asns") or []) if isinstance(a, dict)]

        rpki_status = None
        upstreams: List[str] = []
        if asns and prefix:
            primary_asn = asns[0]
            c_rp, rp, _ = fetch_json(
                f"https://stat.ripe.net/data/rpki-validation/data.json?resource={primary_asn}&prefix={prefix}",
                config,
                timeout=8,
            )
            if c_rp == 200 and isinstance(rp, dict):
                rpki_status = (rp.get("data") or {}).get("status")

            c_nb, nb, _ = fetch_json(
                f"https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS{primary_asn}",
                config,
                timeout=8,
            )
            if c_nb == 200 and isinstance(nb, dict):
                for n in (nb.get("data") or {}).get("neighbours", [])[:40]:
                    if isinstance(n, dict) and n.get("type") == "left":
                        upstreams.append(f"AS{n.get('asn')}")

        return ToolResult(
            self.name,
            self.category,
            ip,
            "ok",
            source_url=url,
            data={
                "announced_prefix": prefix,
                "origin_asns": [f"AS{a}" for a in asns],
                "asn_holders": holders,
                "rpki_roa_status": rpki_status,
                "upstream_transit_asns": upstreams[:15],
            },
        )
