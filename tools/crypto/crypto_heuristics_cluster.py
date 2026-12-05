"""On-chain forensic heuristics: BTC Common-Input-Ownership clustering, peeling/dusting & operator UTC window."""

from collections import Counter
from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Set

from core.http_client import fetch_json
from tools.base import BaseOSINTTool, ToolResult


class CryptoForensicHeuristics(BaseOSINTTool):
    name = "crypto_forensic_heuristics"
    category = "crypto"
    description = "Runs BTC Common-Input-Ownership (CIOH) co-spender clustering, peeling/dust heuristics, and operator UTC window."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        addr = target.strip()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, addr, "skipped")

        if re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", addr):
            url = f"https://mempool.space/api/address/{addr}/txs"
            code, txs, err = fetch_json(url, config, timeout=12)
            if code != 200 or not isinstance(txs, list) or not txs:
                return ToolResult(self.name, self.category, addr, "no_data", source_url=url, error=err)

            cioh_co_spenders: Set[str] = set()
            tx_hours: Counter[int] = Counter()
            timestamps: List[int] = []
            dust_count = 0
            peel_candidates = 0

            for tx in txs:
                bt = (tx.get("status") or {}).get("block_time")
                if bt:
                    timestamps.append(int(bt))
                    tx_hours[datetime.fromtimestamp(int(bt), tz=timezone.utc).hour] += 1

                vin_addrs = [
                    (vin.get("prevout") or {}).get("scriptpubkey_address")
                    for vin in tx.get("vin", [])
                    if (vin.get("prevout") or {}).get("scriptpubkey_address")
                ]
                vout = tx.get("vout", [])
                if addr in vin_addrs:
                    # Common-Input-Ownership Heuristic: all inputs in same tx likely share controller
                    for a in vin_addrs:
                        if a != addr:
                            cioh_co_spenders.add(a)
                    if len(vin_addrs) == 1 and len(vout) == 2:
                        peel_candidates += 1

                for out in vout:
                    if out.get("scriptpubkey_address") == addr and (out.get("value") or 0) <= 600:
                        dust_count += 1

            flags: List[str] = []
            if cioh_co_spenders:
                flags.append(f"cioh_cluster_detected:{len(cioh_co_spenders)}_co_spenders")
            if peel_candidates >= 3:
                flags.append("peeling_chain_pattern")
            if dust_count > 0:
                flags.append(f"possible_dusting_outputs:{dust_count}")

            return ToolResult(
                self.name, self.category, addr, "ok", source_url=url,
                data={
                    "chain": "BTC",
                    "cioh_cluster_addresses": sorted(cioh_co_spenders)[:25],
                    "heuristic_flags": flags,
                    "first_seen_utc": datetime.fromtimestamp(min(timestamps), tz=timezone.utc).isoformat() if timestamps else None,
                    "last_seen_utc": datetime.fromtimestamp(max(timestamps), tz=timezone.utc).isoformat() if timestamps else None,
                    "peak_tx_utc_hours": [h for h, _ in tx_hours.most_common(4)],
                },
            )

        if re.match(r"^0x[a-fA-F0-9]{40}$", addr):
            url = f"https://eth.blockscout.com/api/v2/addresses/{addr}/transactions"
            code, payload, err = fetch_json(url, config, timeout=10)
            items = (payload or {}).get("items", []) if isinstance(payload, dict) else []
            if code != 200 or not items:
                return ToolResult(self.name, self.category, addr, "no_data", source_url=url, error=err)

            tx_hours: Counter[int] = Counter()
            contract_calls = 0
            failed_txs = 0
            methods: Counter[str] = Counter()
            for tx in items:
                ts = tx.get("timestamp")
                if ts:
                    try:
                        tx_hours[datetime.fromisoformat(ts.replace("Z", "+00:00")).hour] += 1
                    except ValueError:
                        pass
                if tx.get("method"):
                    contract_calls += 1
                    methods[str(tx["method"])] += 1
                if tx.get("status") == "error":
                    failed_txs += 1

            return ToolResult(
                self.name, self.category, addr, "ok", source_url=url,
                data={
                    "chain": "ETH",
                    "txs_sampled": len(items),
                    "contract_interaction_ratio": round(contract_calls / len(items), 2),
                    "top_contract_methods": dict(methods.most_common(6)),
                    "failed_txs": failed_txs,
                    "peak_tx_utc_hours": [h for h, _ in tx_hours.most_common(4)],
                },
            )

        return ToolResult(self.name, self.category, addr, "skipped")
