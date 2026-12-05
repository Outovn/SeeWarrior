"""Maritime MMSI / MID flag-state resolver with Global Fishing Watch, Equasis & AIS pivots."""

import re
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

MID_PREFIXES = {
    "209": "Cyprus", "210": "Cyprus", "211": "Germany", "212": "Cyprus", "215": "Malta",
    "218": "Germany", "219": "Denmark", "220": "Denmark", "224": "Spain", "225": "Spain",
    "226": "France", "227": "France", "228": "France", "229": "Malta", "230": "Finland",
    "232": "United Kingdom", "233": "United Kingdom", "234": "United Kingdom", "235": "United Kingdom",
    "237": "Greece", "239": "Greece", "240": "Greece", "241": "Greece", "244": "Netherlands",
    "245": "Netherlands", "246": "Netherlands", "247": "Italy", "248": "Malta", "249": "Malta",
    "255": "Portugal (Madeira)", "256": "Malta", "257": "Norway", "258": "Norway", "259": "Norway",
    "261": "Poland", "265": "Sweden", "266": "Sweden", "271": "Turkey", "272": "Ukraine",
    "273": "Russia", "275": "Latvia", "276": "Estonia", "277": "Lithuania",
    "308": "Bahamas", "309": "Bahamas", "311": "Bahamas", "314": "Barbados", "316": "Canada",
    "319": "Cayman Islands", "338": "United States", "351": "Panama", "352": "Panama",
    "353": "Panama", "354": "Panama", "355": "Panama", "356": "Panama", "357": "Panama",
    "366": "United States", "367": "United States", "368": "United States", "369": "United States",
    "370": "Panama", "371": "Panama", "372": "Panama", "373": "Panama", "374": "Panama",
    "375": "St. Vincent & Grenadines", "376": "St. Vincent & Grenadines", "377": "St. Vincent & Grenadines",
    "412": "China", "413": "China", "414": "China", "416": "Taiwan", "431": "Japan", "432": "Japan",
    "440": "South Korea", "441": "South Korea", "470": "United Arab Emirates", "477": "Hong Kong",
    "533": "Malaysia", "538": "Marshall Islands", "563": "Singapore", "564": "Singapore",
    "565": "Singapore", "566": "Singapore", "636": "Liberia", "637": "Liberia",
}


class VesselMMSILookup(BaseOSINTTool):
    name = "vessel_mmsi_flag"
    category = "vessel"
    description = "Extracts Maritime Identification Digits (MID) flag state from 9-digit MMSI and builds AIS/GFW/Equasis pivots."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        mmsi = re.sub(r"\D", "", target)
        if len(mmsi) != 9:
            return ToolResult(self.name, self.category, target, "error", error="MMSI must be 9 digits.")
        mid = mmsi[:3]
        vessel_kind = "Standard Ship Station"
        if mmsi.startswith("00"):
            vessel_kind = "Coast Station"
        elif mmsi.startswith("111"):
            vessel_kind = "SAR Aircraft"
        elif mmsi.startswith("98"):
            vessel_kind = "Auxiliary Craft"
        elif mmsi.startswith("99"):
            vessel_kind = "Aid to Navigation (AtoN)"

        return ToolResult(
            self.name,
            self.category,
            mmsi,
            "ok",
            data={
                "mmsi": mmsi,
                "mid": mid,
                "mmsi_station_type": vessel_kind,
                "flag_state_guess": MID_PREFIXES.get(mid, "Other / Check ITU MID table"),
                "marinetraffic": f"https://www.marinetraffic.com/en/ais/details/ships/mmsi:{mmsi}",
                "vesselfinder": f"https://www.vesselfinder.com/vessels?name={mmsi}",
                "myshiptracking": f"https://www.myshiptracking.com/vessels/mmsi-{mmsi}",
                "global_fishing_watch": "https://globalfishingwatch.org/map",
                "equasis": "https://www.equasis.org/",
            },
        )
