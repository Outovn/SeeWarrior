import hashlib
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class GravatarLookup(BaseOSINTTool):
    name = "email_gravatar_lookup"
    category = "email"
    description = "Queries public Gravatar JSON profile for display name, bio, location, and linked accounts."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        email = target.strip().lower()
        md5_hash = hashlib.md5(email.encode("utf-8")).hexdigest()
        url = f"https://en.gravatar.com/{md5_hash}.json"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, email, "skipped", source_url=url)

        code, payload, err = fetch_json(url, config, timeout=8)
        if code != 200 or not isinstance(payload, dict):
            return ToolResult(self.name, self.category, email, "no_data", source_url=url, error=err if code not in (200, 404, 0) else "")

        entry = (payload.get("entry") or [{}])[0]
        accounts: List[Dict[str, str]] = []
        for acc in entry.get("accounts", []) or []:
            if isinstance(acc, dict):
                accounts.append({
                    "shortname": sanitize_external_text(acc.get("shortname", ""), 40),
                    "username": sanitize_external_text(acc.get("username", ""), 80),
                    "url": sanitize_external_text(acc.get("url", ""), 200),
                })

        urls = [
            sanitize_external_text(u.get("value", ""), 200)
            for u in (entry.get("urls", []) or [])
            if isinstance(u, dict) and u.get("value")
        ]

        return ToolResult(
            self.name,
            self.category,
            email,
            "ok",
            source_url=url,
            data={
                "display_name": sanitize_external_text(entry.get("displayName", ""), 100) or None,
                "preferred_username": sanitize_external_text(entry.get("preferredUsername", ""), 80) or None,
                "current_location": sanitize_external_text(entry.get("currentLocation", ""), 100) or None,
                "about_me": sanitize_external_text(entry.get("aboutMe", ""), 400) or None,
                "profile_url": entry.get("profileUrl"),
                "avatar_url": entry.get("thumbnailUrl"),
                "linked_accounts": accounts,
                "linked_urls": urls,
            },
        )
