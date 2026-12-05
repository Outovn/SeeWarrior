"""Deep public Telegram preview & channel web-archive miner (t.me + t.me/s)."""

import html
import re
from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class TelegramPublicPreview(BaseOSINTTool):
    name = "telegram_public_preview"
    category = "social"
    description = "Fetches t.me & t.me/s public channel/user metadata, subscriber count, recent posts, and embedded entities."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        if ":" in target:
            platform, raw_handle = target.split(":", 1)
            if platform.strip().lower() != "telegram":
                return ToolResult(self.name, self.category, target, "skipped")
        else:
            raw_handle = target

        handle = raw_handle.strip().lstrip("@")
        url = f"https://t.me/{handle}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped", source_url=url)

        code, body, _, _, err = fetch_text(url, config, timeout=8, max_bytes=120_000)
        if code != 200 or not body:
            return ToolResult(self.name, self.category, handle, "no_data", source_url=url, error=err)
        if "tgme_page_title" not in body:
            return ToolResult(self.name, self.category, handle, "no_data", source_url=url)

        title_m = re.search(r'<div class="tgme_page_title"[^>]*><span[^>]*>(.*?)</span>', body, re.S)
        desc_m = re.search(r'<div class="tgme_page_description"[^>]*>(.*?)</div>', body, re.S)
        extra_m = re.search(r'<div class="tgme_page_extra"[^>]*>(.*?)</div>', body, re.S)
        photo_m = re.search(r'<img class="tgme_page_photo_image" src="([^"]+)"', body)

        title = sanitize_external_text(html.unescape(re.sub(r"<[^>]+>", "", title_m.group(1))), 140) if title_m else None
        bio = sanitize_external_text(html.unescape(re.sub(r"<[^>]+>", " ", desc_m.group(1))), 600) if desc_m else None
        extra = sanitize_external_text(html.unescape(re.sub(r"<[^>]+>", " ", extra_m.group(1))), 100) if extra_m else None
        verified = "verified-icon" in body

        entity_type = "user_or_bot" if handle.lower().endswith("bot") else "user"
        if extra:
            if "subscriber" in extra.lower():
                entity_type = "channel"
            elif "member" in extra.lower():
                entity_type = "group"

        # Fetch public channel preview stream t.me/s/<handle> if it's a channel
        recent_posts: List[str] = []
        posts_blob = ""
        if entity_type == "channel":
            c_s, s_body, _, _, _ = fetch_text(f"https://t.me/s/{handle}", config, timeout=8, max_bytes=200_000)
            if c_s == 200 and s_body:
                msgs = re.findall(r'<div class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', s_body, re.S)
                for m_raw in msgs[-10:]:
                    clean_m = sanitize_external_text(html.unescape(re.sub(r"<[^>]+>", " ", m_raw)), 280)
                    if clean_m:
                        recent_posts.append(clean_m)
                posts_blob = "\n".join(recent_posts)

        ents = extract_entities(f"{bio or ''}\n{posts_blob}")
        mentions = sorted({
            m.lstrip("@") for m in [h for h in ents["handles"]] + ents["telegram_links"]
            if m.lstrip("@").lower() != handle.lower()
        })

        return ToolResult(
            self.name,
            self.category,
            f"telegram:@{handle}",
            "ok",
            source_url=url,
            data={
                "display_title": title,
                "entity_type": entity_type,
                "members_or_extra": extra,
                "is_verified": verified,
                "bio": bio,
                "photo_url": photo_m.group(1) if photo_m else None,
                "recent_channel_posts": recent_posts,
                "mentioned_handles": mentions[:12],
                "extracted_emails": ents["emails"][:8],
                "external_domains": ents["domains"][:10],
                "crypto_addresses": (ents["btc_addresses"] + ents["eth_addresses"] + ents["tron_addresses"] + ents["ton_addresses"])[:8],
            },
        )
