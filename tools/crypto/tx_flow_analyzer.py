"""Public on-chain transaction flow & linked-wallet analyzer (BTC, ETH, TRON, TON)."""

from collections import defaultdict
import re
from typing import Any, Dict, List
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


def summarize_flows(
    outgoing_counts: Dict[str, int],
    outgoing_amounts: Dict[str, float],
    incoming_counts: Dict[str, int],
    incoming_amounts: Dict[str, float],
    unit: str,
    top_n: int = 5,
) -> Dict[str, Any]:
    all_linked = sorted(set(outgoing_counts) | set(incoming_counts))
    top_out_count = [
        {"address": a, "tx_count": outgoing_counts[a], "total_amount": round(outgoing_amounts[a], 8), "unit": unit}
        for a in sorted(outgoing_counts, key=lambda k: (outgoing_counts[k], outgoing_amounts[k]), reverse=True)[:top_n]
    ]
    top_out_vol = [
        {"address": a, "total_amount": round(outgoing_amounts[a], 8), "tx_count": outgoing_counts[a], "unit": unit}
        for a in sorted(outgoing_amounts, key=lambda k: outgoing_amounts[k], reverse=True)[:top_n]
    ]
    top_in_vol = [
        {"address": a, "total_amount": round(incoming_amounts[a], 8), "tx_count": incoming_counts[a], "unit": unit}
        for a in sorted(incoming_amounts, key=lambda k: incoming_amounts[k], reverse=True)[:top_n]
    ]
    return {
        "unit": unit,
        "linked_wallet_count": len(all_linked),
        "all_linked_addresses": all_linked[:50],
        "top_outgoing_by_tx_count": top_out_count,
        "top_outgoing_by_volume": top_out_vol,
        "top_incoming_by_volume": top_in_vol,
    }


def parse_btc_txs(target: str, txs: List[Dict[str, Any]]) -> Dict[str, Any]:
    out_cnt: Dict[str, int] = defaultdict(int)
    out_amt: Dict[str, float] = defaultdict(float)
    in_cnt: Dict[str, int] = defaultdict(int)
    in_amt: Dict[str, float] = defaultdict(float)

    for tx in txs:
        in_addrs = {
            vin.get("prevout", {}).get("scriptpubkey_address")
            for vin in tx.get("vin", [])
            if vin.get("prevout", {}).get("scriptpubkey_address")
        }
        if target in in_addrs:
            for vout in tx.get("vout", []):
                dst = vout.get("scriptpubkey_address")
                val = (vout.get("value") or 0) / 1e8
                if dst and dst != target and val > 0:
                    out_cnt[dst] += 1
                    out_amt[dst] += val
        for vout in tx.get("vout", []):
            if vout.get("scriptpubkey_address") == target:
                val = (vout.get("value") or 0) / 1e8
                if val > 0 and in_addrs:
                    share = val / len(in_addrs)
                    for src in in_addrs:
                        if src != target:
                            in_cnt[src] += 1
                            in_amt[src] += share

    summary = summarize_flows(out_cnt, out_amt, in_cnt, in_amt, "BTC")
    summary["total_txs_sampled"] = len(txs)
    return summary


def parse_eth_txs(target: str, items: List[Dict[str, Any]]) -> Dict[str, Any]:
    t_low = target.lower()
    out_cnt: Dict[str, int] = defaultdict(int)
    out_amt: Dict[str, float] = defaultdict(float)
    in_cnt: Dict[str, int] = defaultdict(int)
    in_amt: Dict[str, float] = defaultdict(float)

    for tx in items:
        src = ((tx.get("from") or {}).get("hash") or "").lower()
        dst = ((tx.get("to") or {}).get("hash") or "").lower()
        try:
            val = int(tx.get("value") or 0) / 1e18
        except (ValueError, TypeError):
            val = 0.0
        if src == t_low and dst and dst != t_low:
            out_cnt[dst] += 1
            out_amt[dst] += val
        elif dst == t_low and src and src != t_low:
            in_cnt[src] += 1
            in_amt[src] += val

    summary = summarize_flows(out_cnt, out_amt, in_cnt, in_amt, "ETH")
    summary["total_txs_sampled"] = len(items)
    return summary


def parse_tron_txs(target: str, items: List[Dict[str, Any]]) -> Dict[str, Any]:
    out_cnt: Dict[str, int] = defaultdict(int)
    out_amt: Dict[str, float] = defaultdict(float)
    in_cnt: Dict[str, int] = defaultdict(int)
    in_amt: Dict[str, float] = defaultdict(float)

    for tx in items:
        src = tx.get("ownerAddress") or ""
        dst = tx.get("toAddress") or ""
        try:
            val = float(tx.get("amount") or 0) / 1e6
        except (ValueError, TypeError):
            val = 0.0
        if src == target and dst and dst != target:
            out_cnt[dst] += 1
            out_amt[dst] += val
        elif dst == target and src and src != target:
            in_cnt[src] += 1
            in_amt[src] += val

    summary = summarize_flows(out_cnt, out_amt, in_cnt, in_amt, "TRX")
    summary["total_txs_sampled"] = len(items)
    return summary


class CryptoTxFlowAnalyzer(BaseOSINTTool):
    name = "crypto_tx_flow_analyzer"
    category = "crypto"
    description = "Fetches public transactions to map linked wallets, top outgoing recipients, and top incoming sources."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        addr = target.strip()
        if config.get("offline", False) or requests is None:
            return ToolResult(self.name, self.category, addr, "skipped")

        timeout = config.get("request_timeout_sec", 12)
        try:
            if re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", addr):
                url = f"https://mempool.space/api/address/{addr}/txs"
                resp = requests.get(url, timeout=timeout)
                if resp.status_code != 200:
                    return ToolResult(self.name, self.category, addr, "no_data", source_url=url)
                data = parse_btc_txs(addr, resp.json())
                return ToolResult(self.name, self.category, addr, "ok", source_url=url, data=data)

            if re.match(r"^0x[a-fA-F0-9]{40}$", addr):
                url = f"https://eth.blockscout.com/api/v2/addresses/{addr}/transactions"
                resp = requests.get(url, timeout=timeout)
                if resp.status_code != 200:
                    return ToolResult(self.name, self.category, addr, "no_data", source_url=url)
                data = parse_eth_txs(addr, resp.json().get("items", []))
                return ToolResult(self.name, self.category, addr, "ok", source_url=url, data=data)

            if re.match(r"^T[A-Za-z1-9]{33}$", addr):
                url = f"https://apilist.tronscanapi.com/api/transaction?sort=-timestamp&count=true&limit=50&address={addr}"
                resp = requests.get(url, timeout=timeout)
                if resp.status_code != 200:
                    return ToolResult(self.name, self.category, addr, "no_data", source_url=url)
                data = parse_tron_txs(addr, resp.json().get("data", []))
                return ToolResult(self.name, self.category, addr, "ok", source_url=url, data=data)

            return ToolResult(self.name, self.category, addr, "skipped", data={"reason": "Unsupported chain for live tx flow"})
        except Exception as exc:
            return ToolResult(self.name, self.category, addr, "error", error=str(exc))
