"""Carrier, mobile/landline/VoIP line-type & numbering-plan risk analyzer (RU/UA/MD/BY/NANP/UK)."""

import re
from typing import Any, Dict, List

from tools.base import BaseOSINTTool, ToolResult

NANP_TOLL_FREE = {"800", "888", "877", "866", "855", "844", "833"}

RU_CARRIERS = {
    "910": "MTS (likely original)", "915": "MTS", "916": "MTS", "917": "MTS", "919": "MTS", "985": "MTS",
    "903": "Beeline (likely original)", "905": "Beeline", "906": "Beeline", "909": "Beeline", "960": "Beeline", "961": "Beeline", "962": "Beeline", "963": "Beeline", "964": "Beeline", "965": "Beeline", "967": "Beeline", "968": "Beeline",
    "920": "MegaFon (likely original)", "921": "MegaFon", "922": "MegaFon", "925": "MegaFon", "926": "MegaFon", "929": "MegaFon", "931": "MegaFon", "999": "Yota / MegaFon",
    "900": "Tele2 / T2 (likely original)", "901": "Tele2 / T2", "902": "Tele2 / T2", "904": "Tele2 / T2", "908": "Tele2 / T2", "950": "Tele2 / T2", "951": "Tele2 / T2", "952": "Tele2 / T2", "953": "Tele2 / T2", "977": "Tele2 / T2", "995": "Tinkoff / Tele2 MVNO",
}

UA_CARRIERS = {
    "50": "Vodafone UA", "66": "Vodafone UA", "95": "Vodafone UA", "99": "Vodafone UA",
    "67": "Kyivstar", "68": "Kyivstar", "96": "Kyivstar", "97": "Kyivstar", "98": "Kyivstar",
    "63": "lifecell", "73": "lifecell", "93": "lifecell",
    "89": "SIP / VoIP (Intertelecom/Ukrtelecom)", "94": "Intertelecom / VoIP",
}

MD_CARRIERS = {
    "60": "Orange MD", "68": "Orange MD", "69": "Orange MD",
    "78": "Moldcell", "79": "Moldcell",
    "67": "Unite / Moldtelecom",
}


class VoipAndRiskPrefixDetector(BaseOSINTTool):
    name = "phone_prefix_risk_detector"
    category = "number"
    description = "Identifies mobile vs landline vs VoIP/SIP, original carrier prefix (MNP caveat), and toll-free/premium flags."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        digits = re.sub(r"\D", "", target)
        if len(digits) == 11 and digits.startswith("89"):
            digits = "7" + digits[1:]

        flags: List[str] = []
        line_type = "unknown"
        original_carrier_hint = None

        if len(digits) < 7 or len(digits) > 15:
            flags.append("non_standard_e164_length")

        if len(digits) == 11 and digits.startswith("1"):
            npa = digits[1:4]
            if npa in NANP_TOLL_FREE:
                flags.append("nanp_toll_free")
                line_type = "toll_free"
            elif npa == "900":
                flags.append("nanp_premium_rate")
                line_type = "premium_rate"
            else:
                line_type = "nanp_geographic_or_mobile"
        elif len(digits) == 11 and digits.startswith("7"):
            def_code = digits[1:4]
            if def_code == "800":
                flags.append("ru_toll_free")
                line_type = "toll_free"
            elif def_code == "809":
                flags.append("ru_premium_rate")
                line_type = "premium_rate"
            elif def_code.startswith("9"):
                line_type = "mobile"
                original_carrier_hint = RU_CARRIERS.get(def_code, "RU Mobile (MNP-portable)")
            elif def_code in ("495", "499", "812"):
                line_type = "landline_or_sip_city"
                original_carrier_hint = "Moscow/SPb Fixed/SIP"
            elif digits[1] == "7":
                line_type = "kz_mobile_or_fixed"
        elif digits.startswith("380") and len(digits) == 12:
            ndc = digits[3:5]
            original_carrier_hint = UA_CARRIERS.get(ndc)
            if ndc in ("89", "94"):
                flags.append("ua_voip_sip_prefix")
                line_type = "voip_sip"
            elif original_carrier_hint:
                line_type = "mobile"
        elif digits.startswith("373") and len(digits) == 11:
            ndc = digits[3:5]
            original_carrier_hint = MD_CARRIERS.get(ndc)
            if digits.startswith("373800"):
                flags.append("toll_free")
                line_type = "toll_free"
            elif digits.startswith("373900"):
                flags.append("premium_rate")
                line_type = "premium_rate"
            elif original_carrier_hint:
                line_type = "mobile"
        elif digits.startswith("44"):
            if digits.startswith("44800"):
                flags.append("toll_free")
                line_type = "toll_free"
            elif digits.startswith("4490"):
                flags.append("premium_rate")
                line_type = "premium_rate"
            elif digits.startswith("4470"):
                flags.append("uk_personal_voip_forwarding")
                line_type = "voip_personal_numbering"
            elif digits.startswith("447"):
                line_type = "mobile"

        return ToolResult(
            self.name,
            self.category,
            f"+{digits}",
            "ok",
            data={
                "line_type_estimate": line_type,
                "original_carrier_prefix_hint": original_carrier_hint,
                "risk_flags": flags,
                "digit_length": len(digits),
            },
        )
