import re
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

try:
    import requests
except ImportError:
    requests = None


class GPSCoordsOSINT(BaseOSINTTool):
    name = "gps_coords_reverse_geo"
    category = "gps"
    description = "Parses lat,lon coordinates, queries OpenStreetMap Nominatim, and builds map/satellite pivots."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        m = re.match(r"^\s*(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*$", target)
        if not m:
            return ToolResult(self.name, self.category, target, "error", error="Expected 'lat, lon' decimal coordinates.")
        lat, lon = float(m.group(1)), float(m.group(2))
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return ToolResult(self.name, self.category, target, "error", error="Coordinates out of WGS84 range.")

        address = None
        nom_url = f"https://nominatim.openstreetmap.org/reverse?format=json&lat={lat}&lon={lon}"
        if not config.get("offline", False) and requests is not None:
            try:
                resp = requests.get(nom_url, headers={"User-Agent": config.get("user_agent", "SeeWarrior/8.0")}, timeout=8)
                if resp.status_code == 200:
                    address = resp.json().get("display_name")
            except Exception:
                address = None

        return ToolResult(
            self.name, self.category, f"{lat},{lon}", "ok", source_url=nom_url,
            data={
                "lat": lat,
                "lon": lon,
                "osm_address": address,
                "google_maps": f"https://www.google.com/maps?q={lat},{lon}",
                "openstreetmap": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}",
                "suncalc": f"https://www.suncalc.org/#/{lat},{lon},15/null/null/null/null",
            },
        )
