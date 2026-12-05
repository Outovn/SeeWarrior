"""Multi-source IP geolocation & proxy/hosting flags (ip-api.com + ipapi.co fallback) with GPS pivot."""

from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class GeoIPLookup(BaseOSINTTool):
    name = "ip_geolocation_isp"
    category = "ip"
    description = "Queries ip-api.com (with ipapi.co fallback) for geo, lat/lon, ISP, ASN, timezone, proxy & hosting flags."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        ip = target.strip()
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as,timezone,mobile,proxy,hosting"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, ip, "skipped", source_url=url)

        c1, p1, _ = fetch_json(url, config, timeout=8)
        if c1 == 200 and isinstance(p1, dict) and p1.get("status") == "success":
            clean = sanitize_structure(p1)
            if clean.get("lat") is not None and clean.get("lon") is not None:
                clean["gps_approx"] = f"{clean['lat']},{clean['lon']}"
            clean["is_cloud_hosting"] = bool(clean.get("hosting"))
            clean["is_proxy_or_vpn"] = bool(clean.get("proxy"))
            return ToolResult(self.name, self.category, ip, "ok", source_url=url, data=clean)

        url2 = f"https://ipapi.co/{ip}/json/"
        c2, p2, err2 = fetch_json(url2, config, timeout=8)
        if c2 == 200 and isinstance(p2, dict) and not p2.get("error"):
            clean2 = sanitize_structure({
                "country": p2.get("country_name"),
                "countryCode": p2.get("country_code"),
                "regionName": p2.get("region"),
                "city": p2.get("city"),
                "lat": p2.get("latitude"),
                "lon": p2.get("longitude"),
                "isp": p2.get("org"),
                "as": p2.get("asn"),
                "timezone": p2.get("timezone"),
            })
            return ToolResult(self.name, self.category, ip, "ok", source_url=url2, data=clean2)

        return ToolResult(self.name, self.category, ip, "no_data", source_url=url, error=err2)
