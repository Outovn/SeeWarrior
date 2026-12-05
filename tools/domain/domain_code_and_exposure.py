"""Public code-index search (grep.app), Hudson Rock aggregated OSINT stats & PublicWWW/Sourcegraph pivots."""

import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text, sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class DomainCodeAndExposure(BaseOSINTTool):
    name = "domain_grep_hudson_code_search"
    category = "domain"
    description = "Searches grep.app public code index, queries Hudson Rock Cavalier aggregated domain stats, and builds PublicWWW/Sourcegraph pivots."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        q = urllib.parse.quote(domain)
        pivots = {
            "grep_app": f"https://grep.app/search?q={q}",
            "publicwww": f"https://publicwww.com/websites/%22{q}%22/",
            "sourcegraph": f"https://sourcegraph.com/search?q={q}",
            "github_code": f"https://github.com/search?q=%22{q}%22&type=code",
            "pkg_go_dev": f"https://pkg.go.dev/search?q={q}",
        }
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "ok", data={"code_pivots": pivots})

        data: Dict[str, Any] = {"code_pivots": pivots}

        # 1. grep.app public GitHub code search API
        c_gr, gr, _ = fetch_json(f"https://grep.app/api/search?q={q}", config, timeout=8)
        if c_gr == 200 and isinstance(gr, dict):
            hits_obj = gr.get("hits") or {}
            total = hits_obj.get("total")
            if isinstance(total, dict):
                total = total.get("value")
            repos: List[str] = []
            for h in (hits_obj.get("hits") or [])[:8]:
                rname = ((h.get("repo") or {}).get("raw"))
                if rname:
                    repos.append(sanitize_external_text(rname, 100))
            if total or repos:
                data["grep_app_total_hits"] = total
                data["grep_app_sample_repos"] = sorted(set(repos))

        # 2. Hudson Rock Cavalier aggregated OSINT exposure stats (counts only, no credentials)
        c_hr, hr, _ = fetch_json(
            f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={q}",
            config,
            timeout=9,
        )
        if c_hr == 200 and isinstance(hr, dict):
            summary = {
                "total_stealers": hr.get("total"),
                "employees": hr.get("employees"),
                "users": hr.get("users"),
                "third_parties": hr.get("third_parties"),
                "total_corporate_services": hr.get("totalCorporateServices"),
            }
            clean_sum = {k: v for k, v in sanitize_structure(summary).items() if v not in (None, 0)}
            if clean_sum:
                data["hudson_rock_aggregated_stats"] = clean_sum

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            source_url=pivots["grep_app"],
            data=data,
        )
