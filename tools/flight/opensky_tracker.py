"""Live ADS-B flight state & aircraft registration/operator lookup via OpenSky Network & hexdb.io."""

from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class OpenSkyFlightLookup(BaseOSINTTool):
    name = "flight_opensky_adsb"
    category = "flight"
    description = "Queries OpenSky Network ADS-B state vectors and hexdb.io aircraft registration/type/owner by ICAO24 hex."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ident = target.strip().lower()
        url = f"https://opensky-network.org/api/states/all?icao24={ident}"
        pivots = {
            "adsbexchange": f"https://globe.adsbexchange.com/?icao={ident}",
            "flightradar24": f"https://www.flightradar24.com/{ident}",
            "flightaware": f"https://www.flightaware.com/live/flight/{ident.upper()}",
            "planespotters": f"https://www.planespotters.net/hex/{ident.upper()}",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ident, "ok", source_url=url, data={"pivots": pivots})

        data: Dict[str, Any] = {"pivots": pivots}

        c_os, os_json, _ = fetch_json(url, config, timeout=9)
        if c_os == 200 and isinstance(os_json, dict) and os_json.get("states"):
            s = os_json["states"][0]
            data["live_state"] = {
                "icao24": s[0],
                "callsign": (s[1] or "").strip(),
                "origin_country": s[2],
                "longitude": s[5],
                "latitude": s[6],
                "baro_altitude_m": s[7],
                "on_ground": s[8],
                "velocity_ms": s[9],
                "heading_deg": s[10],
            }

        c_hx, hx_json, _ = fetch_json(f"https://hexdb.io/api/v1/aircraft/{ident}", config, timeout=8)
        if c_hx == 200 and isinstance(hx_json, dict) and hx_json.get("Registration"):
            data["aircraft_registry"] = sanitize_structure(hx_json)

        return ToolResult(self.name, self.category, ident, "ok", source_url=url, data=data)
