"""BIN/IIN analyzer: offline ISO 7812 card scheme detector + dual live BIN lookup (handyapi + binlist)."""

import re
from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


def detect_card_scheme_local(digits: str) -> str:
    n4 = int(digits[:4])
    n2 = int(digits[:2])
    if digits.startswith("4"):
        return "Visa"
    if 2200 <= n4 <= 2204:
        return "MIR (Russian National Payment System)"
    if (51 <= n2 <= 55) or (2221 <= n4 <= 2720):
        return "Mastercard"
    if n2 in (34, 37):
        return "American Express"
    if n4 == 6011 or n2 == 65 or (644 <= int(digits[:3]) <= 649):
        return "Discover"
    if n2 == 62:
        return "China UnionPay"
    if 3528 <= n4 <= 3589:
        return "JCB"
    return "Other / Regional"


class BinPrefixLookup(BaseOSINTTool):
    name = "bin_iin_prefix_lookup"
    category = "bin"
    description = "Detects ISO 7812 scheme locally (Visa/MC/MIR/Amex/UnionPay) and queries HandyAPI & binlist.net."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        digits = re.sub(r"\D", "", target)[:6]
        if len(digits) < 6:
            return ToolResult(self.name, self.category, target, "error", error="Provide 6-digit BIN/IIN prefix.")

        local_scheme = detect_card_scheme_local(digits)
        data: Dict[str, Any] = {"bin": digits, "local_scheme_guess": local_scheme}
        if config.get("offline", False):
            return ToolResult(self.name, self.category, digits, "ok", data=data)

        url = f"https://data.handyapi.com/bin/{digits}"
        c1, h, _ = fetch_json(url, config, timeout=7)
        if c1 == 200 and isinstance(h, dict) and h.get("Status") == "SUCCESS":
            data.update({
                "scheme": h.get("Scheme") or local_scheme,
                "type": h.get("Type"),
                "tier": h.get("CardTier"),
                "country": (h.get("Country") or {}).get("Name"),
                "bank": sanitize_external_text(h.get("Issuer", "") or "", 100) or None,
            })
            return ToolResult(self.name, self.category, digits, "ok", source_url=url, data=data)

        url2 = f"https://lookup.binlist.net/{digits}"
        c2, d, _ = fetch_json(url2, config, headers={"Accept-Version": "3"}, timeout=7)
        if c2 == 200 and isinstance(d, dict):
            data.update({
                "scheme": d.get("scheme") or local_scheme,
                "type": d.get("type"),
                "brand": d.get("brand"),
                "country": (d.get("country") or {}).get("name"),
                "bank": sanitize_external_text(((d.get("bank") or {}).get("name") or ""), 100) or None,
            })

        return ToolResult(self.name, self.category, digits, "ok", source_url=url2, data=data)
