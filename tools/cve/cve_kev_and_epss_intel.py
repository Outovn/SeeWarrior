"""CVE exploitation priority: FIRST EPSS probability, CISA KEV active-exploitation check & GitHub PoC repos."""

import re
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class CVEKevAndEpssIntel(BaseOSINTTool):
    name = "cve_cisa_kev_epss_poc"
    category = "cve"
    description = "Queries FIRST EPSS exploit probability, CISA KEV known-exploited catalog, and GitHub PoC repositories."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        cve = target.strip().upper()
        if not re.match(r"^CVE-\d{4}-\d{4,}$", cve):
            return ToolResult(self.name, self.category, target, "error", error="Expected CVE-YYYY-NNNN.")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, cve, "skipped")

        data: Dict[str, Any] = {"cve": cve}

        # 1. FIRST EPSS score
        c_ep, ep, _ = fetch_json(f"https://api.first.org/data/v1/epss?cve={cve}", config, timeout=8)
        if c_ep == 200 and isinstance(ep, dict) and ep.get("data"):
            row = ep["data"][0]
            data["epss_probability"] = round(float(row.get("epss", 0)), 5)
            data["epss_percentile"] = round(float(row.get("percentile", 0)) * 100, 2)

        # 2. CISA Known Exploited Vulnerabilities (KEV)
        c_kev, kev, _ = fetch_json(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            config,
            timeout=10,
        )
        if c_kev == 200 and isinstance(kev, dict):
            vulns = kev.get("vulnerabilities") or []
            matched = next((v for v in vulns if str(v.get("cveID", "")).upper() == cve), None)
            data["in_cisa_kev"] = bool(matched)
            if matched:
                data["cisa_kev_details"] = {
                    "vendor": sanitize_external_text(matched.get("vendorProject", ""), 80),
                    "product": sanitize_external_text(matched.get("product", ""), 80),
                    "date_added": matched.get("dateAdded"),
                    "due_date": matched.get("dueDate"),
                    "ransomware_use": matched.get("knownRansomwareCampaignUse"),
                }
                data["risk_flags"] = [f"CISA_KEV_ACTIVELY_EXPLOITED:{cve}"]

        # 3. Public GitHub PoC / advisory repositories
        c_gh, gh, _ = fetch_json(
            f"https://api.github.com/search/repositories?q={cve}&sort=stars&per_page=5",
            config,
            timeout=8,
        )
        if c_gh == 200 and isinstance(gh, dict):
            repos: List[Dict[str, Any]] = []
            for r in (gh.get("items") or [])[:5]:
                repos.append({
                    "repo": r.get("full_name"),
                    "stars": r.get("stargazers_count"),
                    "url": r.get("html_url"),
                })
            data["github_public_repos_count"] = gh.get("total_count", len(repos))
            if repos:
                data["github_top_repos"] = repos

        return ToolResult(
            self.name,
            self.category,
            cve,
            "ok" if len(data) > 1 else "no_data",
            source_url=f"https://api.first.org/data/v1/epss?cve={cve}",
            data=data,
        )
