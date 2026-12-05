"""Cross-chain EVM L2 scanner (Base, Arbitrum, Optimism, Polygon), NFTs & Solana recent activity."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

EVM_L2_EXPLORERS = {
    "Base": "https://base.blockscout.com/api/v2/addresses/{addr}",
    "Arbitrum": "https://arbitrum.blockscout.com/api/v2/addresses/{addr}",
    "Optimism": "https://optimism.blockscout.com/api/v2/addresses/{addr}",
    "Polygon": "https://polygon.blockscout.com/api/v2/addresses/{addr}",
}


def _probe_l2(chain: str, tmpl: str, addr: str, config: Dict[str, Any]) -> tuple[str, Dict[str, Any]]:
    code, d, _ = fetch_json(tmpl.format(addr=addr), config, timeout=7)
    if code == 200 and isinstance(d, dict):
        try:
            bal = round(int(d.get("coin_balance") or 0) / 1e18, 6)
        except (ValueError, TypeError):
            bal = 0.0
        has_act = bool(bal > 0 or d.get("has_tokens") or d.get("has_token_transfers") or d.get("is_contract"))
        if has_act:
            return chain, {
                "native_balance": bal,
                "is_contract": bool(d.get("is_contract")),
                "has_tokens": bool(d.get("has_tokens")),
                "has_token_transfers": bool(d.get("has_token_transfers")),
            }
    return chain, {}


class CryptoMultichainEVML2AndSol(BaseOSINTTool):
    name = "crypto_multichain_evm_l2_and_sol"
    category = "crypto"
    description = "Scans 0x addresses across Base/Arbitrum/Optimism/Polygon L2s + NFTs, and Solana recent tx signatures."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        addr = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, addr, "skipped")

        if re.match(r"^0x[a-fA-F0-9]{40}$", addr):
            l2_activity: Dict[str, Any] = {}
            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [pool.submit(_probe_l2, ch, tmpl, addr, config) for ch, tmpl in EVM_L2_EXPLORERS.items()]
                for fut in as_completed(futs):
                    ch, info = fut.result()
                    if info:
                        l2_activity[ch] = info

            # Check Ethereum NFTs
            nfts: List[str] = []
            c_nft, nft_d, _ = fetch_json(
                f"https://eth.blockscout.com/api/v2/addresses/{addr}/tokens?type=ERC-721",
                config,
                timeout=7,
            )
            if c_nft == 200 and isinstance(nft_d, dict):
                for item in (nft_d.get("items") or [])[:8]:
                    tok = item.get("token") or {}
                    if tok.get("name"):
                        nfts.append(sanitize_external_text(tok["name"], 60))

            return ToolResult(
                self.name,
                self.category,
                addr,
                "ok" if (l2_activity or nfts) else "no_data",
                data={
                    "evm_l2_active_chains": l2_activity,
                    "eth_erc721_collections": nfts,
                },
            )

        if re.match(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$", addr) and not addr.startswith(("bc1", "1", "3", "T", "EQ", "UQ")):
            url = "https://api.mainnet-beta.solana.com"
            code, d, _ = fetch_json(
                url,
                config,
                method="POST",
                json_body={"jsonrpc": "2.0", "id": 1, "method": "getSignaturesForAddress", "params": [addr, {"limit": 10}]},
                timeout=8,
            )
            if code == 200 and isinstance(d, dict) and d.get("result"):
                sigs = [
                    {"signature": s.get("signature"), "block_time": s.get("blockTime"), "err": bool(s.get("err"))}
                    for s in d["result"][:10]
                ]
                return ToolResult(self.name, self.category, addr, "ok", source_url=url, data={"solana_recent_txs": sigs})

        return ToolResult(self.name, self.category, addr, "skipped")
