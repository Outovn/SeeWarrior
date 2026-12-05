"""Live cross-index username search (StackExchange, Wikipedia, GitHub users) + variant matrix."""

import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class UsernameDorkVariants(BaseOSINTTool):
    name = "username_dork_variants"
    category = "username"
    description = "Queries live StackExchange, Wikipedia, and GitHub user directories alongside handle variants and dorks."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        variants = sorted({handle, handle.lower(), handle.replace(".", "_"), handle.replace("_", "."), handle.replace("-", "")})
        q = urllib.parse.quote(handle)
        dorks = {
            "exact_web_mentions": f"https://www.google.com/search?q={urllib.parse.quote(chr(34) + handle + chr(34))}",
            "yandex_mentions": f"https://yandex.ru/search/?text={urllib.parse.quote(chr(34) + handle + chr(34))}",
            "pastebin_mentions": f"https://www.google.com/search?q={urllib.parse.quote('site:pastebin.com ' + chr(34) + handle + chr(34))}",
            "github_users": f"https://github.com/search?q={q}&type=users",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "ok", data={"variants": variants, "search_dorks": dorks})

        data: Dict[str, Any] = {"variants": variants, "search_dorks": dorks}

        # 1. StackOverflow / StackExchange user lookup
        c_se, se, _ = fetch_json(
            "https://api.stackexchange.com/2.3/users",
            config,
            params={"inname": handle, "site": "stackoverflow", "pagesize": 5},
            timeout=7,
        )
        if c_se == 200 and isinstance(se, dict) and se.get("items"):
            data["stackoverflow_matches"] = [
                {
                    "display_name": sanitize_external_text(u.get("display_name", ""), 60),
                    "reputation": u.get("reputation"),
                    "location": sanitize_external_text(u.get("location", "") or "", 60) or None,
                    "link": u.get("link"),
                }
                for u in se["items"][:5]
            ]

        # 2. English Wikipedia user/page search
        c_wp, wp, _ = fetch_json(
            "https://en.wikipedia.org/w/api.php",
            config,
            params={"action": "query", "list": "users", "ususers": handle, "usprop": "editcount|registration|groups", "format": "json"},
            timeout=7,
        )
        if c_wp == 200 and isinstance(wp, dict):
            users = ((wp.get("query") or {}).get("users") or [])
            if users and "missing" not in users[0]:
                data["wikipedia_user"] = {
                    "name": users[0].get("name"),
                    "editcount": users[0].get("editcount"),
                    "registration": users[0].get("registration"),
                }

        # 3. GitHub user search fallback (finds close matches if exact username changed)
        c_gh, gh, _ = fetch_json(
            f"https://api.github.com/search/users?q={q}&per_page=5",
            config,
            timeout=7,
        )
        if c_gh == 200 and isinstance(gh, dict) and gh.get("items"):
            data["github_similar_users"] = [u.get("login") for u in gh["items"][:5] if u.get("login")]

        return ToolResult(self.name, self.category, handle, "ok", data=data)
