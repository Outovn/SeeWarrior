"""Deep GEOINT: GeoHash, UTM, Maidenhead Grid, astronomical solar position, elevation & Overpass OSM landmarks."""

from datetime import datetime, timezone
import math
import re
from typing import Any, Dict, List

from core.http_client import fetch_json, fetch_text, get_api_key
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

GEOHASH_BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz"


def encode_geohash(lat: float, lon: float, precision: int = 8) -> str:
    lat_rng, lon_rng = [-90.0, 90.0], [-180.0, 180.0]
    bits, ch, is_lon = 0, 0, True
    out: List[str] = []
    while len(out) < precision:
        if is_lon:
            mid = (lon_rng[0] + lon_rng[1]) / 2
            if lon >= mid:
                ch = (ch << 1) | 1
                lon_rng[0] = mid
            else:
                ch <<= 1
                lon_rng[1] = mid
        else:
            mid = (lat_rng[0] + lat_rng[1]) / 2
            if lat >= mid:
                ch = (ch << 1) | 1
                lat_rng[0] = mid
            else:
                ch <<= 1
                lat_rng[1] = mid
        is_lon = not is_lon
        bits += 1
        if bits == 5:
            out.append(GEOHASH_BASE32[ch])
            bits, ch = 0, 0
    return "".join(out)


def encode_maidenhead(lat: float, lon: float) -> str:
    adj_lon = lon + 180.0
    adj_lat = lat + 90.0
    f1 = chr(ord("A") + int(adj_lon // 20))
    f2 = chr(ord("A") + int(adj_lat // 10))
    s1 = str(int((adj_lon % 20) // 2))
    s2 = str(int((adj_lat % 10) // 1))
    sub1 = chr(ord("a") + int(((adj_lon % 2) * 60) // 5))
    sub2 = chr(ord("a") + int(((adj_lat % 1) * 60) // 2.5))
    return f"{f1}{f2}{s1}{s2}{sub1}{sub2}"


def solar_position_utc(lat: float, lon: float, dt: datetime) -> Dict[str, float]:
    """Compute approximate solar elevation & azimuth (degrees) for shadow GEOINT."""
    doy = dt.timetuple().tm_yday
    hour_utc = dt.hour + dt.minute / 60.0 + dt.second / 3600.0
    gamma = 2.0 * math.pi / 365.0 * (doy - 1 + (hour_utc - 12.0) / 24.0)
    eqtime = 229.18 * (
        0.000075
        + 0.001868 * math.cos(gamma)
        - 0.032077 * math.sin(gamma)
        - 0.014615 * math.cos(2 * gamma)
        - 0.040849 * math.sin(2 * gamma)
    )
    decl = (
        0.006918
        - 0.399912 * math.cos(gamma)
        + 0.070257 * math.sin(gamma)
        - 0.006758 * math.cos(2 * gamma)
        + 0.000907 * math.sin(2 * gamma)
    )
    tst = hour_utc * 60.0 + eqtime + 4.0 * lon
    ha_rad = math.radians((tst / 4.0) - 180.0)
    lat_rad = math.radians(lat)
    cos_zen = max(-1.0, min(1.0, math.sin(lat_rad) * math.sin(decl) + math.cos(lat_rad) * math.cos(decl) * math.cos(ha_rad)))
    zen = math.acos(cos_zen)
    elev = 90.0 - math.degrees(zen)
    az_denom = math.cos(lat_rad) * math.sin(zen)
    if abs(az_denom) < 1e-6:
        az = 180.0
    else:
        cos_az = max(-1.0, min(1.0, (math.sin(lat_rad) * cos_zen - math.sin(decl)) / az_denom))
        az = math.degrees(math.acos(cos_az))
        az = (az + 180.0) % 360.0 if math.degrees(ha_rad) > 0 else (540.0 - az) % 360.0
    return {"solar_elevation_deg": round(elev, 2), "solar_azimuth_deg": round(az, 2)}


class GPSGeointDeepAnalyzer(BaseOSINTTool):
    name = "gps_geoint_analyzer"
    category = "gps"
    description = "Computes GeoHash, UTM zone, Maidenhead grid, solar azimuth/elevation, elevation, and nearby OSM landmarks."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        m = re.match(r"^\s*(-?\d{1,2}(?:\.\d+)?)\s*,\s*(-?\d{1,3}(?:\.\d+)?)\s*$", target)
        if not m:
            return ToolResult(self.name, self.category, target, "error", error="Invalid lat,lon.")
        lat, lon = float(m.group(1)), float(m.group(2))
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            return ToolResult(self.name, self.category, target, "error", error="Coordinates out of WGS84 bounds.")

        utm_zone = int((lon + 180) // 6) + 1
        hemisphere = "N" if lat >= 0 else "S"
        now_utc = datetime.now(timezone.utc)
        solar = solar_position_utc(lat, lon, now_utc)
        # 24-hour shadow-azimuth curve for today (every 2 hours UTC) for shadow-to-time GEOINT
        solar_curve = {
            f"{h:02d}:00Z": solar_position_utc(lat, lon, now_utc.replace(hour=h, minute=0, second=0))
            for h in range(0, 24, 2)
        }

        data: Dict[str, Any] = {
            "geohash_8": encode_geohash(lat, lon, 8),
            "maidenhead_grid": encode_maidenhead(lat, lon),
            "utm_zone": f"{utm_zone}{hemisphere}",
            "solar_now_utc": solar,
            "solar_24h_shadow_curve_utc": solar_curve,
            "geoint_map_pivots": {
                "suncalc": f"https://www.suncalc.org/#/{lat},{lon},16/null/null/null/null",
                "shademap": f"https://shademap.app/@{lat},{lon},16z",
                "mooncalc": f"https://www.mooncalc.org/#/{lat},{lon},15/null/null/null/null",
                "wikimapia": f"https://wikimapia.org/#lang=en&lat={lat}&lon={lon}&z=16&m=w",
                "satellites_pro": f"https://satellites.pro/#{lat},{lon},16",
                "livingatlas_wayback": "https://livingatlas.arcgis.com/wayback/",
                "zoom_earth": f"https://zoom.earth/maps/satellite/#view={lat},{lon},14z",
                "peakvisor": f"https://peakvisor.com/panorama.html?lat={lat}&lng={lon}",
                "openinframap": f"https://openinframap.org/#14/{lat}/{lon}",
                "mapillary": f"https://www.mapillary.com/app/?lat={lat}&lng={lon}&z=16",
                "yandex_maps": f"https://yandex.ru/maps/?ll={lon}%2C{lat}&z=16",
                "instant_streetview": f"https://www.instantstreetview.com/@{lat},{lon},0h,0p,1z",
                "nasa_firms_firemap": f"https://firms.modaps.eosdis.nasa.gov/map/#d:24hrs;@{lon},{lat},12z",
                "sentinel_hub_eo": f"https://apps.sentinel-hub.com/eo-browser/?zoom=14&lat={lat}&lng={lon}",
            },
        }

        if config.get("offline", False):
            return ToolResult(self.name, self.category, f"{lat},{lon}", "ok", data=data)

        # Open-Meteo Elevation + Current Weather & Sunrise/Sunset
        c_el, el_json, _ = fetch_json(
            f"https://api.open-meteo.com/v1/elevation?latitude={lat}&longitude={lon}",
            config,
            timeout=7,
        )
        if c_el == 200 and isinstance(el_json, dict) and el_json.get("elevation"):
            data["elevation_meters"] = el_json["elevation"][0]

        c_wx, wx_json, _ = fetch_json(
            f"https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}&current_weather=true&daily=sunrise,sunset&timezone=auto",
            config,
            timeout=7,
        )
        if c_wx == 200 and isinstance(wx_json, dict):
            data["iana_timezone"] = wx_json.get("timezone")
            if wx_json.get("current_weather"):
                data["current_weather"] = wx_json["current_weather"]
            daily = wx_json.get("daily") or {}
            if daily.get("sunrise") and daily.get("sunset"):
                data["sunrise_local"] = daily["sunrise"][0]
                data["sunset_local"] = daily["sunset"][0]

        # OpenStreetMap Overpass nearby notable POIs (450m) + strategic infra (aerodromes, ports, power, industrial within 2km)
        overpass_q = (
            f"[out:json][timeout:8];("
            f"node(around:450,{lat},{lon})[name];"
            f"way(around:450,{lat},{lon})[name][highway];"
            f"nwr(around:2000,{lat},{lon})[aeroway];"
            f"nwr(around:2000,{lat},{lon})[harbour];"
            f"nwr(around:2000,{lat},{lon})[power=substation];"
            f");out body 30;"
        )
        c_ov, ov_json, _ = fetch_json(
            "https://overpass-api.de/api/interpreter",
            config,
            method="POST",
            data={"data": overpass_q},
            timeout=9,
        )
        if c_ov == 200 and isinstance(ov_json, dict):
            landmarks: List[Dict[str, Any]] = []
            streets: set[str] = set()
            strategic_infra: List[Dict[str, Any]] = []
            for el in ov_json.get("elements", [])[:30]:
                tags = el.get("tags") or {}
                nm = sanitize_external_text(tags.get("name", ""), 80)
                if tags.get("aeroway") or tags.get("harbour") or tags.get("power") == "substation":
                    strategic_infra.append({
                        "name": nm or "(unnamed)",
                        "kind": tags.get("aeroway") or tags.get("power") or "harbour",
                    })
                    continue
                if not nm:
                    continue
                if tags.get("highway"):
                    streets.add(nm)
                else:
                    kind = tags.get("amenity") or tags.get("shop") or tags.get("tourism") or tags.get("public_transport") or tags.get("building") or "poi"
                    landmarks.append({"name": nm, "type": sanitize_external_text(str(kind), 40)})
            if streets:
                data["nearby_streets"] = sorted(streets)[:10]
            if landmarks:
                data["nearby_osm_landmarks"] = landmarks[:12]
            if strategic_infra:
                data["strategic_infra_2km"] = strategic_infra[:10]

        # Optional NASA FIRMS thermal anomaly check (past 24h within ~0.2 deg box)
        firms_key = get_api_key(config, "nasa_firms")
        if firms_key:
            bbox = f"{lon - 0.15:.3f},{lat - 0.15:.3f},{lon + 0.15:.3f},{lat + 0.15:.3f}"
            c_fm, fm_csv, _, _, _ = fetch_text(
                f"https://firms.modaps.eosdis.nasa.gov/api/area/csv/{firms_key}/VIIRS_SNPP_NRT/{bbox}/1",
                config,
                timeout=8,
                max_bytes=40_000,
            )
            if c_fm == 200 and fm_csv:
                rows = [ln for ln in fm_csv.splitlines() if ln.strip()]
                data["nasa_firms_thermal_anomalies_24h"] = max(0, len(rows) - 1)

        return ToolResult(
            self.name,
            self.category,
            f"{lat},{lon}",
            "ok",
            source_url=f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}",
            data=data,
        )
