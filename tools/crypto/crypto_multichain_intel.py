"""Multi-chain live balance, token holdings, ENS/TON DNS, and scam/contract tags (BTC, ETH, TRON, TON, SOL)."""

import re
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class CryptoMultichainIntel(BaseOSINTTool):
    name = "crypto_balance_tokens_and_tags"
    category = "crypto"
    description = "Queries live balances, ERC20/TRC20/Jetton tokens, ENS/.ton DNS, and scam/contract tags across BTC, ETH, TRON, TON, SOL."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        addr = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, addr, "skipped")

        # 1. Bitcoin (mempool.space)
        if re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", addr):
            url = f"https://mempool.space/api/address/{addr}"
            code, d, err = fetch_json(url, config, timeout=10)
            if code != 200 or not isinstance(d, dict):
                return ToolResult(self.name, self.category, addr, "no_data", source_url=url, error=err)
            cs = d.get("chain_stats") or {}
            ms = d.get("mempool_stats") or {}
            funded = cs.get("funded_txo_sum", 0)
            spent = cs.get("spent_txo_sum", 0)
            return ToolResult(
                self.name, self.category, addr, "ok", source_url=url,
                data={
                    "chain": "BTC",
                    "balance_btc": round((funded - spent) / 1e8, 8),
                    "total_received_btc": round(funded / 1e8, 8),
                    "total_sent_btc": round(spent / 1e8, 8),
                    "tx_count": cs.get("tx_count", 0),
                    "unspent_utxo_count": cs.get("funded_txo_count", 0) - cs.get("spent_txo_count", 0),
                    "mempool_tx_count": ms.get("tx_count", 0),
                },
            )

        # 2. Ethereum (Blockscout v2)
        if re.match(r"^0x[a-fA-F0-9]{40}$", addr):
            url = f"https://eth.blockscout.com/api/v2/addresses/{addr}"
            code, d, err = fetch_json(url, config, timeout=10)
            if code != 200 or not isinstance(d, dict):
                return ToolResult(self.name, self.category, addr, "no_data", source_url=url, error=err)
            try:
                eth_bal = round(int(d.get("coin_balance") or 0) / 1e18, 6)
            except (ValueError, TypeError):
                eth_bal = 0.0

            tokens: List[Dict[str, Any]] = []
            c_tok, t_data, _ = fetch_json(f"https://eth.blockscout.com/api/v2/addresses/{addr}/tokens?type=ERC-20", config, timeout=8)
            if c_tok == 200 and isinstance(t_data, dict):
                for item in (t_data.get("items") or [])[:8]:
                    tok = item.get("token") or {}
                    try:
                        dec = int(tok.get("decimals") or 18)
                        val = round(int(item.get("value") or 0) / (10 ** dec), 4)
                    except (ValueError, TypeError):
                        val = 0.0
                    tokens.append({
                        "symbol": sanitize_external_text(tok.get("symbol", ""), 20),
                        "name": sanitize_external_text(tok.get("name", ""), 50),
                        "balance": val,
                    })

            return ToolResult(
                self.name, self.category, addr, "ok", source_url=url,
                data={
                    "chain": "ETH",
                    "balance_eth": eth_bal,
                    "is_contract": bool(d.get("is_contract")),
                    "is_verified_contract": bool(d.get("is_verified")),
                    "ens_name": d.get("ens_domain_name"),
                    "public_tags": [sanitize_external_text(t.get("name", ""), 60) for t in (d.get("public_tags") or []) if isinstance(t, dict)],
                    "is_scam": bool(d.get("is_scam")),
                    "tokens": tokens,
                },
            )

        # 3. TRON (Tronscan)
        if re.match(r"^T[A-Za-z1-9]{33}$", addr):
            url = f"https://apilist.tronscanapi.com/api/accountv2?address={addr}"
            code, d, err = fetch_json(url, config, timeout=10)
            if code != 200 or not isinstance(d, dict):
                return ToolResult(self.name, self.category, addr, "no_data", source_url=url, error=err)
            trx_bal = round(float(d.get("balance") or 0) / 1e6, 6)
            trc20_tokens: List[Dict[str, Any]] = []
            for tok in (d.get("withPriceTokens") or [])[:10]:
                if tok.get("tokenType") == "trc20":
                    try:
                        dec = int(tok.get("tokenDecimal") or 6)
                        bal = round(int(tok.get("balance") or 0) / (10 ** dec), 4)
                    except (ValueError, TypeError):
                        bal = 0.0
                    trc20_tokens.append({
                        "symbol": sanitize_external_text(tok.get("tokenAbbr", ""), 20),
                        "balance": bal,
                    })
            return ToolResult(
                self.name, self.category, addr, "ok", source_url=url,
                data={
                    "chain": "TRON",
                    "balance_trx": trx_bal,
                    "total_txs": d.get("totalTransactionCount"),
                    "account_tag": sanitize_external_text(d.get("addressTag", "") or "", 80) or None,
                    "date_created_ms": d.get("date_created"),
                    "tokens": trc20_tokens,
                },
            )

        # 4. TON (tonapi.io)
        if re.match(r"^(EQ|UQ)[A-Za-z0-9_-]{46}$", addr):
            url = f"https://tonapi.io/v2/accounts/{addr}"
            code, d, err = fetch_json(url, config, timeout=10)
            if code != 200 or not isinstance(d, dict):
                return ToolResult(self.name, self.category, addr, "no_data", source_url=url, error=err)
            ton_bal = round(int(d.get("balance") or 0) / 1e9, 6)
            return ToolResult(
                self.name, self.category, addr, "ok", source_url=url,
                data={
                    "chain": "TON",
                    "balance_ton": ton_bal,
                    "status": d.get("status"),
                    "ton_dns": d.get("name"),
                    "interfaces": d.get("interfaces", []),
                    "is_scam": bool(d.get("is_scam")),
                    "last_activity_ts": d.get("last_activity"),
                },
            )

        # 5. Solana (public mainnet RPC)
        if re.match(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$", addr):
            url = "https://api.mainnet-beta.solana.com"
            code, d, err = fetch_json(
                url, config, method="POST",
                json_body={"jsonrpc": "2.0", "id": 1, "method": "getBalance", "params": [addr]},
                timeout=8,
            )
            if code == 200 and isinstance(d, dict) and "result" in d:
                lamports = (d.get("result") or {}).get("value", 0)
                return ToolResult(
                    self.name, self.category, addr, "ok", source_url=url,
                    data={"chain": "SOL", "balance_sol": round(lamports / 1e9, 6)},
                )

        return ToolResult(self.name, self.category, addr, "skipped")
