"""Live creative/gaming/music community profile verifier + OG metadata & link extractor."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any, Dict, Tuple

from core.entity_extractor import extract_entities
from core.http_client import fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

COMMUNITY_SPECS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "Twitch": ("https://www.twitch.tv/{u}", ("unless you've got a time machine",)),
    "Steam": ("https://steamcommunity.com/id/{u}", ("the specified profile could not be found",)),
    "Pinterest": ("https://www.pinterest.com/{u}/", ("user not found", "page not found")),
    "Behance": ("https://www.behance.net/{u}", ("page not found", "oops! we can't find")),
    "Dribbble": ("https://dribbble.com/{u}", ("whoops, that page is gone",)),
    "Vimeo": ("https://vimeo.com/{u}", ("page not found", "sorry, we couldn't find")),
    "SoundCloud": ("https://soundcloud.com/{u}", ("we can't find that user",)),
    "Bandcamp": ("https://{u}.bandcamp.com", ("sorry, that something isn't here",)),
    "Patreon": ("https://www.patreon.com/{u}", ("page not found", "404")),
    "Linktree": ("https://linktr.ee/{u}", ("the page you're looking for doesn't exist",)),
    "Flickr": ("https://www.flickr.com/people/{u}/", ("page not found", "404")),
    "SlideShare": ("https://www.slideshare.net/{u}", ("page not found", "404")),
}


def _probe_community(name: str, spec: Tuple[str, Tuple[str, ...]], u: str, config: Dict[str, Any]) -> Tuple[str, str, bool, str]:
    tmpl, negs = spec
    url = tmpl.format(u=u)
    code, body, _, final_url, err = fetch_text(url, config, timeout=min(7, int(config.get("request_timeout_sec", 10))), max_bytes=90_000)
    if err or code != 200 or not body:
        return name, url, False, ""
    low = body.lower()
    if any(m in low for m in negs):
        return name, url, False, ""
    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    og_d = re.search(r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']+)', body, re.I)
    og_t = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)', body, re.I)
    can_m = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)', body, re.I)
    pos_blob = " ".join([
        title_m.group(1) if title_m else "",
        og_t.group(1) if og_t else "",
        can_m.group(1) if can_m else "",
        final_url,
    ]).lower()
    if u.lower() not in pos_blob:
        return name, url, False, ""
    meta_txt = sanitize_external_text(f"{og_t.group(1) if og_t else ''} {og_d.group(1) if og_d else ''}".strip(), 220)
    return name, url, True, meta_txt


class ExtendedCommunityPivots(BaseOSINTTool):
    name = "username_extended_pivots"
    category = "username"
    description = "Live checks 12 creative/gaming/music platforms with false-positive filtering and bio/link extraction."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        u = target.strip().lstrip("@")
        candidates = {k: v[0].format(u=u) for k, v in COMMUNITY_SPECS.items()}
        if config.get("offline", False):
            return ToolResult(self.name, self.category, u, "skipped", data={"candidate_urls": candidates})

        found: Dict[str, str] = {}
        bios: Dict[str, str] = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_probe_community, k, s, u, config) for k, s in COMMUNITY_SPECS.items()]
            for fut in as_completed(futs):
                name, url, ok, meta = fut.result()
                if ok:
                    found[name] = url
                    if meta:
                        bios[name] = meta

        ents = extract_entities(" ".join(bios.values()))
        return ToolResult(
            self.name,
            self.category,
            u,
            "ok" if found else "no_data",
            data={
                "found_profiles": dict(sorted(found.items())),
                "extracted_bios": bios,
                "emails": ents["emails"][:5],
                "verified_domains": ents["domains"][:5],
                "telegram_handles": ents["telegram_links"][:5],
            },
        )
