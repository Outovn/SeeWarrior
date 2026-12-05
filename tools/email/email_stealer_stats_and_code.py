"""Email aggregated stealer-exposure stats (Hudson Rock OSINT) & public code search (grep.app)."""

import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class EmailStealerStatsAndCode(BaseOSINTTool):
    name = "email_stealer_stats_and_code"
    category = "email"
    description = "Checks grep.app public repo mentions and Hudson Rock Cavalier aggregated OSINT metadata for an email."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        email = target.strip().lower()
        if "@" not in email:
            return ToolResult(self.name, self.category, email, "error", error="Invalid email.")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, email, "skipped")

        q = urllib.parse.quote(email)
        data: Dict[str, Any] = {}

        # 1. grep.app email mentions in public code
        c_gr, gr, _ = fetch_json(f"https://grep.app/api/search?q={q}", config, timeout=8)
        if c_gr == 200 and isinstance(gr, dict):
            hits_obj = gr.get("hits") or {}
            repos: List[str] = []
            for h in (hits_obj.get("hits") or [])[:8]:
                rname = ((h.get("repo") or {}).get("raw"))
                if rname:
                    repos.append(sanitize_external_text(rname, 100))
            if repos:
                data["grep_app_repos"] = sorted(set(repos))

        # 2. Hudson Rock Cavalier aggregated email OSINT (sanitized metadata only, never credentials)
        c_hr, hr, _ = fetch_json(
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email={q}",
            config,
            timeout=9,
        )
        if c_hr == 200 and isinstance(hr, dict):
            stealers = hr.get("stealers") or []
            if stealers:
                data["hudson_rock_stealer_incidents"] = len(stealers)
                data["hudson_rock_families"] = sorted({
                    sanitize_external_text(str(s.get("stealer_family") or s.get("operating_system") or "unknown"), 50)
                    for s in stealers[:5]
                    if isinstance(s, dict)
                })
                data["risk_flags"] = [f"hudson_rock_stealer_exposure_count:{len(stealers)}"]

        return ToolResult(
            self.name,
            self.category,
            email,
            "ok" if data else "no_data",
            source_url=f"https://grep.app/search?q={q}",
            data=data,
        )
