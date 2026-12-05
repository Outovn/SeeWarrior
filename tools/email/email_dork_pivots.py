"""Live email web/archive/academic mention search (ORCID, Wikipedia, Archive.org) + multi-engine dork matrix."""

import urllib.parse
from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class EmailDorkPivots(BaseOSINTTool):
    name = "email_dork_pivots"
    category = "email"
    description = "Queries ORCID, Archive.org, and HackerNews Algolia for public email mentions + generates multi-engine dorks."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        email = target.strip().lower()
        q = urllib.parse.quote(f'"{email}"')
        dorks = {
            "google_exact": f"https://www.google.com/search?q={q}",
            "yandex_exact": f"https://yandex.ru/search/?text={q}",
            "github_commits": f"https://www.google.com/search?q={urllib.parse.quote('site:github.com ' + chr(34) + email + chr(34))}",
            "pastebin": f"https://www.google.com/search?q={urllib.parse.quote('site:pastebin.com ' + chr(34) + email + chr(34))}",
            "docs_pdfs": f"https://www.google.com/search?q={urllib.parse.quote('filetype:pdf ' + chr(34) + email + chr(34))}",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, email, "ok", data={"dorks": dorks})

        data: Dict[str, Any] = {"dorks": dorks}

        # 1. HackerNews Algolia mentions
        c_hn, hn, _ = fetch_json(
            "https://hn.algolia.com/api/v1/search",
            config,
            params={"query": f'"{email}"', "hitsPerPage": 5},
            timeout=7,
        )
        if c_hn == 200 and isinstance(hn, dict) and hn.get("hits"):
            data["hackernews_mentions"] = [
                {
                    "author": h.get("author"),
                    "title": sanitize_external_text(str(h.get("title") or h.get("story_title") or ""), 100),
                    "objectID": h.get("objectID"),
                }
                for h in hn["hits"][:5]
            ]

        # 2. Archive.org mentions
        c_ar, ar, _ = fetch_json(
            "https://archive.org/advancedsearch.php",
            config,
            params={"q": f'"{email}"', "fl[]": ["identifier", "title"], "rows": 5, "output": "json"},
            timeout=8,
        )
        if c_ar == 200 and isinstance(ar, dict):
            docs = ((ar.get("response") or {}).get("docs") or [])
            if docs:
                data["archive_org_mentions"] = [
                    {"identifier": d.get("identifier"), "title": sanitize_external_text(str(d.get("title", "")), 100)}
                    for d in docs[:5]
                ]

        # 3. ORCID researcher email query
        c_or, orcid, _ = fetch_json(
            f"https://pub.orcid.org/v3.0/search/?q=email:{urllib.parse.quote(email)}&rows=3",
            config,
            headers={"Accept": "application/json"},
            timeout=7,
        )
        if c_or == 200 and isinstance(orcid, dict) and orcid.get("result"):
            data["orcid_profiles"] = [
                (r.get("orcid-identifier") or {}).get("path")
                for r in orcid["result"][:3]
                if isinstance(r, dict)
            ]

        return ToolResult(self.name, self.category, email, "ok", data=data)
