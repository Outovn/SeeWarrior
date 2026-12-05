"""Dependency-free deep phone OSINT: international prefix/operator intelligence, format permutations & messenger pivots."""

import re
import urllib.parse
from typing import Any, Dict, List

from tools.base import BaseOSINTTool, ToolResult

# Prefix -> (country, iso, default_utc_offset, mobile_prefixes_hint)
COUNTRY_PREFIX_DB = {
    "1": ("United States / Canada (NANP)", "US/CA", "UTC-8..UTC-5", "NANP 10-digit"),
    "7": ("Russia / Kazakhstan", "RU/KZ", "UTC+2..UTC+12", "9xx = Mobile RU; 70x/77x = Mobile KZ"),
    "33": ("France", "FR", "UTC+1", "6x/7x = Mobile"),
    "34": ("Spain", "ES", "UTC+1", "6xx/7xx = Mobile"),
    "39": ("Italy", "IT", "UTC+1", "3xx = Mobile"),
    "40": ("Romania", "RO", "UTC+2", "7xx = Mobile"),
    "44": ("United Kingdom", "GB", "UTC+0", "7xxx = Mobile"),
    "48": ("Poland", "PL", "UTC+1", "5xx/6xx/7xx/88x = Mobile"),
    "49": ("Germany", "DE", "UTC+1", "15x/16x/17x = Mobile"),
    "90": ("Turkey", "TR", "UTC+3", "5xx = Mobile"),
    "371": ("Latvia", "LV", "UTC+2", "2xxx = Mobile"),
    "372": ("Estonia", "EE", "UTC+2", "5xxx = Mobile"),
    "373": ("Moldova", "MD", "UTC+2", "6x/7x = Mobile (Orange/Moldcell/Unite)"),
    "374": ("Armenia", "AM", "UTC+4", "9x/77/55/4x = Mobile"),
    "375": ("Belarus", "BY", "UTC+3", "29/25/33/44 = Mobile"),
    "380": ("Ukraine", "UA", "UTC+2", "50/63/66/67/68/73/9x = Mobile"),
    "971": ("United Arab Emirates", "AE", "UTC+4", "5x = Mobile"),
    "972": ("Israel", "IL", "UTC+2", "5x = Mobile"),
    "995": ("Georgia", "GE", "UTC+4", "5xx = Mobile"),
    "998": ("Uzbekistan", "UZ", "UTC+5", "9x = Mobile"),
}


class PhoneDeepIntelligence(BaseOSINTTool):
    name = "phone_deep_intelligence"
    category = "number"
    description = "Generates OSINT search permutations, identifies country/mobile prefixes, and builds messenger/directory pivots."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        digits = re.sub(r"\D", "", target)
        if len(digits) < 7:
            return ToolResult(self.name, self.category, target, "error", error="Too few digits.")

        # Normalize local 89... Russian numbers to 79...
        e164_digits = digits
        if len(digits) == 11 and digits.startswith("89"):
            e164_digits = "7" + digits[1:]

        matched_prefix = ""
        country_info = ("Unknown", "", "", "")
        for pref in sorted(COUNTRY_PREFIX_DB.keys(), key=len, reverse=True):
            if e164_digits.startswith(pref):
                matched_prefix = pref
                country_info = COUNTRY_PREFIX_DB[pref]
                break

        nsn = e164_digits[len(matched_prefix):] if matched_prefix else e164_digits
        e164 = f"+{e164_digits}"

        # High-value search engine permutations (formats people paste in CVs, classifieds, Telegram)
        perms: List[str] = [e164, e164_digits]
        if matched_prefix == "7" and len(nsn) == 10:
            perms.extend([
                f"8{nsn}",
                f"+7 ({nsn[:3]}) {nsn[3:6]}-{nsn[6:8]}-{nsn[8:]}",
                f"8 ({nsn[:3]}) {nsn[3:6]}-{nsn[6:8]}-{nsn[8:]}",
                f"{nsn[:3]}-{nsn[3:6]}-{nsn[6:8]}-{nsn[8:]}",
            ])
        elif len(nsn) >= 8:
            perms.extend([
                f"+{matched_prefix} {nsn[:3]} {nsn[3:6]} {nsn[6:]}",
                f"{nsn[:3]}-{nsn[3:6]}-{nsn[6:]}",
            ])

        dork_expr = " OR ".join(f'"{p}"' for p in perms[:4])
        return ToolResult(
            self.name,
            self.category,
            e164,
            "ok",
            data={
                "e164": e164,
                "country": country_info[0],
                "iso_hint": country_info[1],
                "utc_window_hint": country_info[2],
                "numbering_hint": country_info[3],
                "search_permutations": perms,
                "messenger_pivots": {
                    "whatsapp_deep_link": f"https://wa.me/{e164_digits}",
                    "telegram_deep_link": f"https://t.me/{e164}",
                    "viber_deep_link": f"viber://chat?number=%2B{e164_digits}",
                },
                "osint_dork_urls": {
                    "google_permutations": f"https://www.google.com/search?q={urllib.parse.quote(dork_expr)}",
                    "yandex_permutations": f"https://yandex.ru/search/?text={urllib.parse.quote(dork_expr)}",
                    "github_mentions": f"https://www.google.com/search?q={urllib.parse.quote('site:github.com OR site:pastebin.com ' + dork_expr)}",
                },
            },
        )
