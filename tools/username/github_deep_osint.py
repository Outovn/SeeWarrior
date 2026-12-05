"""Deep GitHub user profiler: metadata, account age, Twitter handle, email, top starred repos."""

from datetime import datetime, timezone
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class GitHubDeepOSINT(BaseOSINTTool):
    name = "github_deep_osint"
    category = "username"
    description = "Fetches GitHub profile metadata, account age, Twitter handle, public email, and top starred repositories."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        url = f"https://api.github.com/users/{handle}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped", source_url=url)

        code, u, err = fetch_json(url, config, timeout=9)
        if code != 200 or not isinstance(u, dict):
            return ToolResult(self.name, self.category, handle, "no_data" if code in (404, 0) else "error", source_url=url, error=err)

        account_age_days = None
        if u.get("created_at"):
            try:
                cdt = datetime.fromisoformat(str(u["created_at"]).replace("Z", "+00:00"))
                account_age_days = (datetime.now(timezone.utc) - cdt).days
            except ValueError:
                pass

        # Fetch top starred non-fork repos
        c_r, repos, _ = fetch_json(f"https://api.github.com/users/{handle}/repos?per_page=30&sort=updated", config, timeout=8)
        top_repos: List[Dict[str, Any]] = []
        if c_r == 200 and isinstance(repos, list):
            own = [r for r in repos if isinstance(r, dict) and not r.get("fork")]
            own.sort(key=lambda r: r.get("stargazers_count", 0), reverse=True)
            for r in own[:5]:
                top_repos.append({
                    "name": r.get("name"),
                    "stars": r.get("stargazers_count"),
                    "language": r.get("language"),
                    "homepage": sanitize_external_text(r.get("homepage", "") or "", 120) or None,
                })

        emails = [u["email"].lower()] if u.get("email") else []

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok",
            source_url=u.get("html_url", url),
            data={
                "name": sanitize_external_text(u.get("name", "") or "", 100) or None,
                "company": sanitize_external_text(u.get("company", "") or "", 100) or None,
                "blog": sanitize_external_text(u.get("blog", "") or "", 160) or None,
                "location": sanitize_external_text(u.get("location", "") or "", 100) or None,
                "bio": sanitize_external_text(u.get("bio", "") or "", 260) or None,
                "twitter_username": u.get("twitter_username"),
                "emails": emails,
                "public_repos": u.get("public_repos"),
                "public_gists": u.get("public_gists"),
                "followers": u.get("followers"),
                "following": u.get("following"),
                "created_at": u.get("created_at"),
                "account_age_days": account_age_days,
                "top_starred_repos": top_repos,
            },
        )
