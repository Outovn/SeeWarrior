"""Live public archive/HN phone mention probe + formatted permutation matrix & multi-engine dorks."""

import re
import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class PhoneFootprintDorks(BaseOSINTTool):
    name = "phone_footprint_dorks"
    category = "number"
    description = "Searches Archive.org and HackerNews for public phone number mentions and builds formatted search dorks."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        digits = re.sub(r"\D", "", target)
        if len(digits) == 11 and digits.startswith("89"):
            digits = "7" + digits[1:]
        e164 = f"+{digits}"
        formats: List[str] = [e164, digits]
        if digits.startswith("7") and len(digits) == 11:
            nsn = digits[1:]
            formats.extend([f"8{nsn}", f"+7 ({nsn[:3]}) {nsn[3:6]}-{nsn[6:8]}-{nsn[8:]}"])

        query_expr = " OR ".join(f'"{f}"' for f in formats[:3])
        dorks = {
            "general_web": f"https://www.google.com/search?q={urllib.parse.quote(query_expr)}",
            "yandex_web": f"https://yandex.ru/search/?text={urllib.parse.quote(query_expr)}",
            "social_media": f"https://www.google.com/search?q={urllib.parse.quote('(site:vk.com OR site:linkedin.com OR site:instagram.com) (' + query_expr + ')')}",
            "telegram_web": f"https://www.google.com/search?q={urllib.parse.quote('site:t.me (' + query_expr + ')')}",
            "reputation_spam": f"https://www.google.com/search?q={urllib.parse.quote('(' + query_expr + ') (spam OR scam OR отзывы)')}",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, e164, "ok", data={"formats": formats, "dorks": dorks})

        data: Dict[str, Any] = {"formats": formats, "dorks": dorks}

        # Live Archive.org mention search
        c_ar, ar, _ = fetch_json(
            "https://archive.org/advancedsearch.php",
            config,
            params={"q": f'"{e164}" OR "{digits}"', "fl[]": ["identifier", "title"], "rows": 5, "output": "json"},
            timeout=8,
        )
        if c_ar == 200 and isinstance(ar, dict):
            docs = ((ar.get("response") or {}).get("docs") or [])
            if docs:
                data["archive_org_mentions"] = [
                    {"identifier": d.get("identifier"), "title": sanitize_external_text(str(d.get("title", "")), 100)}
                    for d in docs[:5]
                ]

        # Live HackerNews Algolia mention search
        c_hn, hn, _ = fetch_json(
            "https://hn.algolia.com/api/v1/search",
            config,
            params={"query": f'"{e164}"', "hitsPerPage": 5},
            timeout=7,
        )
        if c_hn == 200 and isinstance(hn, dict) and hn.get("hits"):
            data["hackernews_mentions"] = [
                {"author": h.get("author"), "title": sanitize_external_text(str(h.get("title") or ""), 100)}
                for h in hn["hits"][:5]
            ]

        return ToolResult(self.name, self.category, e164, "ok", data=data)
