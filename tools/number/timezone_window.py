"""Dependency-free IANA timezone & calling/activity window analyzer for phone numbers."""

from datetime import datetime, timezone
import re
from typing import Any, Dict, List
from zoneinfo import ZoneInfo

from tools.base import BaseOSINTTool, ToolResult

try:
    import phonenumbers
    from phonenumbers import timezone as pn_tz
except ImportError:
    phonenumbers = None

COUNTRY_ZONES: Dict[str, List[str]] = {
    "1": ["America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles"],
    "7": ["Europe/Moscow", "Asia/Yekaterinburg", "Asia/Novosibirsk", "Asia/Vladivostok"],
    "33": ["Europe/Paris"],
    "34": ["Europe/Madrid"],
    "39": ["Europe/Rome"],
    "40": ["Europe/Bucharest"],
    "44": ["Europe/London"],
    "48": ["Europe/Warsaw"],
    "49": ["Europe/Berlin"],
    "90": ["Europe/Istanbul"],
    "371": ["Europe/Riga"],
    "372": ["Europe/Tallinn"],
    "373": ["Europe/Chisinau"],
    "374": ["Asia/Yerevan"],
    "375": ["Europe/Minsk"],
    "380": ["Europe/Kyiv"],
    "971": ["Asia/Dubai"],
    "972": ["Asia/Jerusalem"],
    "995": ["Asia/Tbilisi"],
    "998": ["Asia/Tashkent"],
}

NANP_EAST = {"201", "202", "203", "212", "215", "216", "301", "305", "313", "404", "407", "410", "412", "516", "617", "646", "703", "718", "917"}
NANP_WEST = {"206", "213", "310", "323", "408", "415", "425", "503", "510", "619", "650", "702", "714", "818", "858", "949"}


def _infer_zones(digits: str) -> List[str]:
    if len(digits) == 11 and digits.startswith("89"):
        digits = "7" + digits[1:]
    if digits.startswith("1") and len(digits) == 11:
        ac = digits[1:4]
        if ac in NANP_EAST:
            return ["America/New_York"]
        if ac in NANP_WEST:
            return ["America/Los_Angeles"]
    if digits.startswith("7") and len(digits) == 11:
        if digits[1] == "7" and digits[2] in ("0", "7", "1", "2"):
            return ["Asia/Almaty"]
        if digits[1:4] in ("495", "499", "812"):
            return ["Europe/Moscow"]
    for pref in sorted(COUNTRY_ZONES.keys(), key=len, reverse=True):
        if digits.startswith(pref):
            return COUNTRY_ZONES[pref]
    return []


class PhoneTimezoneWindow(BaseOSINTTool):
    name = "phone_timezone_window"
    category = "number"
    description = "Computes current local time, UTC offset, and activity window (business/evening/sleeping) from phone prefix."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        raw = target.strip()
        digits = re.sub(r"\D", "", raw)
        if not digits:
            return ToolResult(self.name, self.category, raw, "error", error="No digits.")

        zones: List[str] = []
        if phonenumbers is not None:
            try:
                parsed = phonenumbers.parse(raw if raw.startswith("+") else f"+{digits}", None)
                zones = list(pn_tz.time_zones_for_number(parsed))
            except Exception:
                zones = []
        if not zones:
            zones = _infer_zones(digits)

        if not zones:
            return ToolResult(self.name, self.category, raw, "no_data")

        now_utc = datetime.now(timezone.utc)
        local_times: Dict[str, str] = {}
        windows: Dict[str, str] = {}
        for z in zones[:5]:
            dt = now_utc.astimezone(ZoneInfo(z))
            local_times[z] = dt.strftime("%Y-%m-%d %H:%M (%Z)")
            h = dt.hour
            windows[z] = "business_hours" if 9 <= h < 18 else ("evening_active" if 18 <= h < 23 else "likely_sleeping")

        return ToolResult(
            self.name,
            self.category,
            raw,
            "ok",
            data={"local_times": local_times, "activity_windows": windows},
        )
