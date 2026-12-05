"""Live chain/address overview via Blockchair/Mempool + curated multi-explorer pivots."""

import re
from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class CryptoExplorerPivots(BaseOSINTTool):
    name = "crypto_explorer_pivots"
    category = "crypto"
    description = "Queries Blockchair dashboard/mempool fees for live context and builds chain-specific explorer links."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        addr = target.strip()
        explorers = {
            "etherscan": f"https://etherscan.io/address/{addr}",
            "mempool_btc": f"https://mempool.space/address/{addr}",
            "blockchair": f"https://blockchair.com/search?q={addr}",
            "tronscan": f"https://tronscan.org/#/address/{addr}",
            "solscan": f"https://solscan.io/account/{addr}",
            "tonviewer": f"https://tonviewer.com/{addr}",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, addr, "ok", data={"explorer_urls": explorers})

        data: Dict[str, Any] = {"explorer_urls": explorers}

        # Live Blockchair address dashboard for BTC or ETH
        chain = None
        if re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", addr):
            chain = "bitcoin"
        elif re.match(r"^0x[a-fA-F0-9]{40}$", addr):
            chain = "ethereum"

        if chain:
            c_bc, bc, _ = fetch_json(
                f"https://api.blockchair.com/{chain}/dashboards/address/{addr}?limit=1",
                config,
                timeout=8,
            )
            if c_bc == 200 and isinstance(bc, dict):
                addr_info = ((bc.get("data") or {}).get(addr) or (bc.get("data") or {}).get(addr.lower()) or {}).get("address")
                if isinstance(addr_info, dict):
                    data["blockchair_summary"] = sanitize_structure({
                        "first_seen_receiving": addr_info.get("first_seen_receiving"),
                        "last_seen_receiving": addr_info.get("last_seen_receiving"),
                        "first_seen_spending": addr_info.get("first_seen_spending"),
                        "last_seen_spending": addr_info.get("last_seen_spending"),
                        "received_usd": addr_info.get("received_usd"),
                        "spent_usd": addr_info.get("spent_usd"),
                    })

        return ToolResult(self.name, self.category, addr, "ok", data=data)
