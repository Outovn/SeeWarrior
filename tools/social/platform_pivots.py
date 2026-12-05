"""Social handle syntax validation + live cross-platform existence check across major social networks."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any, Dict

from core.http_client import fetch_json, fetch_text
from tools.base import BaseOSINTTool, ToolResult

PLATFORM_URLS = {
    "telegram": "https://t.me/{h}",
    "tiktok": "https://www.tiktok.com/@{h}",
    "instagram": "https://www.instagram.com/{h}/",
    "x": "https://x.com/{h}",
    "vk": "https://vk.com/{h}",
    "youtube": "https://www.youtube.com/@{h}",
    "bluesky": "https://bsky.app/profile/{h}.bsky.social",
    "mastodon": "https://mastodon.social/@{h}",
    "reddit": "https://www.reddit.com/user/{h}",
}

SYNTAX_REGEX = {
    "telegram": r"^[A-Za-z0-9_]{5,32}$",
    "tiktok": r"^[A-Za-z0-9_.]{2,24}$",
    "instagram": r"^[A-Za-z0-9_.]{1,30}$",
    "x": r"^[A-Za-z0-9_]{1,15}$",
    "vk": r"^[A-Za-z0-9_.]{3,32}$",
    "reddit": r"^[A-Za-z0-9_-]{3,20}$",
}


class SocialPlatformPivots(BaseOSINTTool):
    name = "social_platform_pivots"
    category = "social"
    description = "Validates handle syntax, live-checks handle availability across Telegram/Bluesky/Mastodon/Reddit/VK/YouTube, and builds pivots."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        if ":" in target:
            platform, raw_handle = target.split(":", 1)
            platform = platform.strip().lower()
        else:
            platform, raw_handle = "telegram", target

        handle = raw_handle.strip().lstrip("@")
        pat = SYNTAX_REGEX.get(platform)
        syntax_valid = bool(re.match(pat, handle)) if pat else True
        profile_url = PLATFORM_URLS.get(platform, "https://www.google.com/search?q={h}").format(h=handle)

        data: Dict[str, Any] = {
            "platform": platform,
            "handle": f"@{handle}",
            "syntax_valid_for_platform": syntax_valid,
            "direct_public_url": profile_url,
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, f"{platform}:@{handle}", "ok", source_url=profile_url, data=data)

        def check_cross(plat: str) -> tuple[str, bool, str]:
            u = PLATFORM_URLS[plat].format(h=handle)
            if plat == "bluesky":
                c, d, _ = fetch_json(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={handle}.bsky.social", config, timeout=6)
                return plat, c == 200 and isinstance(d, dict) and bool(d.get("did")), u
            if plat == "mastodon":
                c, d, _ = fetch_json(f"https://mastodon.social/api/v1/accounts/lookup?acct={handle}", config, timeout=6)
                return plat, c == 200 and isinstance(d, dict) and bool(d.get("id")), u
            if plat == "reddit":
                c, d, _ = fetch_json(f"https://www.reddit.com/user/{handle}/about.json", config, timeout=6)
                return plat, c == 200 and isinstance(d, dict) and bool((d.get("data") or {}).get("id")), u
            if plat == "telegram":
                c, body, _, _, _ = fetch_text(u, config, timeout=6, max_bytes=60_000)
                return plat, c == 200 and "tgme_page_title" in body, u
            if plat == "vk":
                c, body, _, _, _ = fetch_text(u, config, timeout=6, max_bytes=60_000)
                return plat, c == 200 and "404" not in body[:1500].lower() and "страница не найдена" not in body.lower(), u
            if plat == "youtube":
                c, body, _, _, _ = fetch_text(u, config, timeout=6, max_bytes=80_000)
                return plat, c == 200 and '"channelId":"UC' in body, u
            return plat, False, u

        live_hits: Dict[str, str] = {}
        with ThreadPoolExecutor(max_workers=6) as pool:
            for fut in as_completed([pool.submit(check_cross, p) for p in ("telegram", "bluesky", "mastodon", "reddit", "vk", "youtube")]):
                p, ok, u = fut.result()
                if ok:
                    live_hits[p] = u
        data["live_cross_platform_hits"] = dict(sorted(live_hits.items()))

        return ToolResult(self.name, self.category, f"{platform}:@{handle}", "ok", source_url=profile_url, data=data)
