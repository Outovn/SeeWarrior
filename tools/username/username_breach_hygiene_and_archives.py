"""Public GitHub Gists entity miner & Archive.org creator/uploader search."""

from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class UsernameGistsAndArchiveOrg(BaseOSINTTool):
    name = "username_gists_and_archive_org"
    category = "username"
    description = "Inspects public GitHub Gists and Archive.org uploaded/authored items for a username."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped")

        data: Dict[str, Any] = {}
        text_chunks: List[str] = []

        # 1. Public GitHub Gists
        c_g, gists, _ = fetch_json(
            f"https://api.github.com/users/{handle}/gists?per_page=10",
            config,
            timeout=8,
        )
        if c_g == 200 and isinstance(gists, list) and gists:
            gist_summaries: List[Dict[str, Any]] = []
            for g in gists[:8]:
                desc = sanitize_external_text(g.get("description", "") or "", 140)
                files = list((g.get("files") or {}).keys())[:5]
                text_chunks.append(desc)
                gist_summaries.append({
                    "id": g.get("id"),
                    "files": files,
                    "description": desc,
                    "url": g.get("html_url"),
                })
            data["github_public_gists"] = gist_summaries

        # 2. Archive.org creator/uploader search
        c_ar, ar, _ = fetch_json(
            "https://archive.org/advancedsearch.php",
            config,
            params={
                "q": f'creator:("{handle}") OR uploader:("{handle}")',
                "fl[]": ["identifier", "title", "mediatype", "publicdate"],
                "rows": 8,
                "output": "json",
            },
            timeout=9,
        )
        if c_ar == 200 and isinstance(ar, dict):
            docs = ((ar.get("response") or {}).get("docs") or [])
            if docs:
                data["archive_org_items"] = [
                    {
                        "identifier": d.get("identifier"),
                        "title": sanitize_external_text(str(d.get("title", "")), 120),
                        "mediatype": d.get("mediatype"),
                        "date": d.get("publicdate"),
                    }
                    for d in docs[:8]
                ]

        if text_chunks:
            ents = extract_entities(" ".join(text_chunks))
            if ents["emails"]:
                data["emails"] = ents["emails"][:5]
            if ents["domains"]:
                data["verified_domains"] = ents["domains"][:5]

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok" if data else "no_data",
            data=data,
        )
