"""Keybase cryptographic identity proofs (PGP fingerprints, linked domains, BTC/ZEC/Stellar) & Ubuntu HKP."""

import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class KeybasePGPLookup(BaseOSINTTool):
    name = "pgp_keyserver_lookup"
    category = "username"
    description = "Queries Keybase for verified proofs, PGP fingerprints & linked crypto addresses, plus Ubuntu HKP search."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        url = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={urllib.parse.quote(handle)}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped", source_url=url)

        data: Dict[str, Any] = {}
        c_kb, kb, _ = fetch_json(url, config, timeout=8)
        them = ((kb or {}).get("them") or [None])[0] if isinstance(kb, dict) else None
        if c_kb == 200 and them:
            proofs = [
                {
                    "type": p.get("proof_type"),
                    "nametag": sanitize_external_text(p.get("nametag", ""), 80),
                    "url": sanitize_external_text(p.get("service_url", ""), 180),
                }
                for p in (them.get("proofs_summary") or {}).get("all", [])
                if isinstance(p, dict)
            ]
            prim = ((them.get("public_keys") or {}).get("primary") or {})
            cryptos = them.get("cryptocurrency_addresses") or {}
            btc_addrs = [a.get("address") for a in (cryptos.get("bitcoin") or []) if isinstance(a, dict) and a.get("address")]
            zec_addrs = [a.get("address") for a in (cryptos.get("zcash") or []) if isinstance(a, dict) and a.get("address")]
            verified_domains = [
                p["nametag"] for p in proofs
                if p.get("type") in ("dns", "generic_web_site") and "." in p.get("nametag", "")
            ]
            data["keybase_profile"] = f"https://keybase.io/{handle}"
            data["keybase_full_name"] = sanitize_external_text(((them.get("profile") or {}).get("full_name") or ""), 80) or None
            data["verified_proofs"] = proofs
            if prim.get("key_fingerprint"):
                data["pgp_key_fingerprint"] = prim.get("key_fingerprint")
            if verified_domains:
                data["verified_domains"] = verified_domains
            if btc_addrs or zec_addrs:
                data["crypto_addresses"] = btc_addrs + zec_addrs

        # Ubuntu HKP keyserver search by handle
        c_hk, hk_body, _, _, _ = fetch_text(
            f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={urllib.parse.quote(handle)}",
            config,
            timeout=7,
            max_bytes=16_000,
        )
        if c_hk == 200 and "uid:" in hk_body:
            uids: List[str] = []
            for ln in hk_body.splitlines():
                if ln.startswith("uid:"):
                    uids.append(sanitize_external_text(urllib.parse.unquote(ln.split(":", 2)[1]), 140))
            if uids:
                data["hkp_pgp_uids"] = uids[:6]

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok" if data else "no_data",
            source_url=f"https://keybase.io/{handle}",
            data=data,
        )
