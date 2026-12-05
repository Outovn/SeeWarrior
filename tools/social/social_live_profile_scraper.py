"""Live public social profile scraper for Bluesky, Mastodon (rel=me verified links), Reddit, YouTube, TikTok & VK."""

import html
import json
import re
from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class SocialPublicProfileIntel(BaseOSINTTool):
    name = "social_public_profile_intel"
    category = "social"
    description = "Fetches live public profile details, verified rel=me links, and embedded entities across Bluesky, Mastodon, Reddit, YouTube, TikTok, VK."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        if ":" in target:
            platform, raw_handle = target.split(":", 1)
            platform = platform.strip().lower()
        else:
            platform, raw_handle = "telegram", target
        handle = raw_handle.strip().lstrip("@")

        if config.get("offline", False) or platform == "telegram":
            return ToolResult(self.name, self.category, target, "skipped")

        if platform == "bluesky":
            actor = handle if "." in handle else f"{handle}.bsky.social"
            url = f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={actor}"
            c, d, err = fetch_json(url, config, timeout=8)
            if c != 200 or not isinstance(d, dict):
                return ToolResult(self.name, self.category, target, "no_data", source_url=url, error=err)
            desc = sanitize_external_text(d.get("description", ""), 500)
            ents = extract_entities(desc)
            return ToolResult(
                self.name, self.category, f"bluesky:@{actor}", "ok", source_url=f"https://bsky.app/profile/{actor}",
                data={
                    "did": d.get("did"),
                    "display_name": sanitize_external_text(d.get("displayName", ""), 100),
                    "bio": desc,
                    "followers": d.get("followersCount"),
                    "following": d.get("followsCount"),
                    "posts_count": d.get("postsCount"),
                    "extracted_emails": ents["emails"],
                    "external_domains": ents["domains"],
                    "mentioned_handles": ents["telegram_links"],
                },
            )

        if platform == "mastodon":
            url = f"https://mastodon.social/api/v1/accounts/lookup?acct={handle}"
            c, d, err = fetch_json(url, config, timeout=8)
            if c != 200 or not isinstance(d, dict):
                return ToolResult(self.name, self.category, target, "no_data", source_url=url, error=err)
            note = sanitize_external_text(re.sub(r"<[^>]+>", " ", d.get("note", "")), 500)
            verified_links: List[str] = []
            for f in d.get("fields", []) or []:
                if isinstance(f, dict) and f.get("verified_at"):
                    val_txt = re.sub(r"<[^>]+>", "", f.get("value", ""))
                    verified_links.append(sanitize_external_text(val_txt, 160))
            ents = extract_entities(f"{note} {' '.join(verified_links)}")
            return ToolResult(
                self.name, self.category, f"mastodon:@{handle}", "ok", source_url=d.get("url", url),
                data={
                    "display_name": sanitize_external_text(d.get("display_name", ""), 100),
                    "bio": note,
                    "created_at": d.get("created_at"),
                    "followers": d.get("followers_count"),
                    "verified_links": verified_links,
                    "external_domains": ents["domains"],
                    "extracted_emails": ents["emails"],
                },
            )

        if platform == "reddit":
            url = f"https://www.reddit.com/user/{handle}/about.json"
            c, d, err = fetch_json(url, config, timeout=8)
            u = (d or {}).get("data") if isinstance(d, dict) else None
            if c != 200 or not u:
                return ToolResult(self.name, self.category, target, "no_data", source_url=url, error=err)
            sub_desc = sanitize_external_text(((u.get("subreddit") or {}).get("public_description") or ""), 400)
            ents = extract_entities(sub_desc)
            return ToolResult(
                self.name, self.category, f"reddit:u/{handle}", "ok", source_url=f"https://www.reddit.com/user/{handle}",
                data={
                    "total_karma": u.get("total_karma"),
                    "created_utc": u.get("created_utc"),
                    "is_mod": u.get("is_mod"),
                    "bio": sub_desc or None,
                    "external_domains": ents["domains"],
                    "extracted_emails": ents["emails"],
                },
            )

        if platform == "youtube":
            url = f"https://www.youtube.com/@{handle}"
            c, body, _, final_u, err = fetch_text(url, config, timeout=9, max_bytes=250_000)
            if c != 200 or not body:
                return ToolResult(self.name, self.category, target, "no_data", source_url=url, error=err)
            cid_m = re.search(r'"channelId":"(UC[A-Za-z0-9_-]{20,})"', body)
            title_m = re.search(r'<meta property="og:title" content="([^"]+)"', body)
            desc_m = re.search(r'<meta property="og:description" content="([^"]*)"', body)
            desc = sanitize_external_text(html.unescape(desc_m.group(1)), 400) if desc_m else ""
            ents = extract_entities(desc)
            return ToolResult(
                self.name, self.category, f"youtube:@{handle}", "ok", source_url=final_u,
                data={
                    "channel_id": cid_m.group(1) if cid_m else None,
                    "title": sanitize_external_text(html.unescape(title_m.group(1)), 120) if title_m else None,
                    "description": desc or None,
                    "extracted_emails": ents["emails"],
                    "external_domains": ents["domains"],
                    "mentioned_handles": ents["telegram_links"],
                },
            )

        if platform in ("tiktok", "vk", "instagram", "x"):
            tmpl = {
                "tiktok": f"https://www.tiktok.com/@{handle}",
                "vk": f"https://vk.com/{handle}",
                "instagram": f"https://www.instagram.com/{handle}/",
                "x": f"https://x.com/{handle}",
            }[platform]
            c, body, _, final_u, err = fetch_text(tmpl, config, timeout=8, max_bytes=180_000)
            if c != 200 or not body:
                return ToolResult(self.name, self.category, target, "no_data", source_url=tmpl, error=err)
            og_t = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)', body, re.I)
            og_d = re.search(r'<meta[^>]+property=["\']og:description["\'][^>]+content=["\']([^"\']+)', body, re.I)
            desc = sanitize_external_text(html.unescape(og_d.group(1)), 400) if og_d else ""
            ents = extract_entities(desc)
            return ToolResult(
                self.name, self.category, f"{platform}:@{handle}", "ok", source_url=final_u,
                data={
                    "og_title": sanitize_external_text(html.unescape(og_t.group(1)), 120) if og_t else None,
                    "og_description": desc or None,
                    "extracted_emails": ents["emails"],
                    "external_domains": ents["domains"],
                    "mentioned_handles": ents["telegram_links"],
                },
            )

        return ToolResult(self.name, self.category, target, "skipped")
