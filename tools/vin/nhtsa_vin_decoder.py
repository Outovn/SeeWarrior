"""ISO 3779 VIN check-digit + model-year + WMI decoder & NHTSA vPIC vehicle intelligence."""

import re
from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

WMI_REGIONS = {
    "1": "United States", "2": "Canada", "3": "Mexico", "4": "United States", "5": "United States",
    "J": "Japan", "K": "South Korea", "L": "China", "S": "United Kingdom", "V": "France / Spain",
    "W": "Germany", "X": "Russia / CIS", "Y": "Sweden / Finland", "Z": "Italy",
}

VIN_TRANSLIT = {
    **{str(i): i for i in range(10)},
    "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
    "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
    "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
}
VIN_WEIGHTS = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
YEAR_CODES = "ABCDEFGHJKLMNPRSTVWXY123456789"


def validate_vin_check_digit(vin: str) -> bool:
    if len(vin) != 17 or any(ch not in VIN_TRANSLIT for ch in vin):
        return False
    total = sum(VIN_TRANSLIT[ch] * w for ch, w in zip(vin, VIN_WEIGHTS))
    rem = total % 11
    expected = "X" if rem == 10 else str(rem)
    return vin[8] == expected


class NHTSAVinDecoder(BaseOSINTTool):
    name = "vin_nhtsa_decoder"
    category = "vin"
    description = "Validates ISO 3779 VIN check digit locally (WMI/year) and queries NHTSA vPIC for full vehicle specs."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        vin = re.sub(r"[^A-HJ-NPR-Z0-9]", "", target.strip().upper())
        if len(vin) != 17:
            return ToolResult(self.name, self.category, target, "error", error="VIN must be 17 characters (excluding I, O, Q).")

        year_idx = YEAR_CODES.find(vin[9])
        year_candidates = [2010 + year_idx, 1980 + year_idx] if year_idx != -1 else []
        decoded: Dict[str, Any] = {
            "vin": vin,
            "wmi": vin[:3],
            "wmi_region": WMI_REGIONS.get(vin[0], "Other"),
            "iso3779_check_digit_valid": validate_vin_check_digit(vin),
            "model_year_candidates": year_candidates,
        }

        url = f"https://vpic.nhtsa.dot.gov/api/vehicles/DecodeVinValues/{vin}?format=json"
        if not config.get("offline", False):
            code, payload, _ = fetch_json(url, config, timeout=10)
            if code == 200 and isinstance(payload, dict):
                row = (payload.get("Results") or [{}])[0]
                for k in (
                    "Make", "Model", "ModelYear", "Manufacturer", "BodyClass",
                    "VehicleType", "PlantCountry", "PlantCity", "FuelTypePrimary",
                    "DriveType", "EngineCylinders", "DisplacementL",
                ):
                    if row.get(k):
                        decoded[k.lower()] = sanitize_external_text(str(row[k]), 100)

        return ToolResult(self.name, self.category, vin, "ok", source_url=url, data=decoded)
