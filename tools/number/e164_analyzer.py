import re
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone
except ImportError:
    phonenumbers = None

FALLBACK_COUNTRY_CODES = {
    "1": "United States / Canada (NANP)", "7": "Russia / Kazakhstan", "33": "France",
    "34": "Spain", "39": "Italy", "40": "Romania", "44": "United Kingdom",
    "48": "Poland", "49": "Germany", "90": "Turkey", "373": "Moldova",
    "375": "Belarus", "380": "Ukraine", "971": "United Arab Emirates", "972": "Israel",
}


class PhoneNumberAnalyzer(BaseOSINTTool):
    name = "phone_e164_analyzer"
    category = "number"
    description = "Normalizes phone numbers to E.164 and extracts country, region, carrier, and timezones."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        raw = target.strip()
        digits = re.sub(r"\D", "", raw)
        if not digits:
            return ToolResult(self.name, self.category, raw, "error", error="No digits found.")

        e164_guess = f"+{digits}"
        if phonenumbers is not None:
            try:
                parsed = phonenumbers.parse(e164_guess, None)
                return ToolResult(
                    self.name, self.category, raw, "ok",
                    data={
                        "valid": phonenumbers.is_valid_number(parsed),
                        "possible": phonenumbers.is_possible_number(parsed),
                        "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
                        "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                        "country_code": parsed.country_code,
                        "region_code": phonenumbers.region_code_for_number(parsed),
                        "location": geocoder.description_for_number(parsed, "en"),
                        "carrier": carrier.name_for_number(parsed, "en"),
                        "timezones": list(timezone.time_zones_for_number(parsed)),
                    },
                )
            except Exception as exc:
                return ToolResult(self.name, self.category, raw, "error", error=str(exc))

        matched = "Unknown"
        for prefix in sorted(FALLBACK_COUNTRY_CODES.keys(), key=len, reverse=True):
            if digits.startswith(prefix):
                matched = FALLBACK_COUNTRY_CODES[prefix]
                break

        return ToolResult(
            self.name, self.category, raw, "ok",
            data={"e164": e164_guess, "digits_only": digits, "country_guess": matched},
        )
