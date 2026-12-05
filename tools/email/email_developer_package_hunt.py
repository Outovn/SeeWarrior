"""Email-to-developer intelligence: GitHub commit author-email search, npm maintainer & GitLab search."""

import urllib.parse
from typing import Any, Dict, List, Set

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class EmailDeveloperPackageHunt(BaseOSINTTool):
    name = "email_npm_gitlab_commits_hunt"
    category = "email"
    description = "Searches GitHub public commits by author-email, npm registry packages, and GitLab users."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        email = target.strip().lower()
        if "@" not in email:
            return ToolResult(self.name, self.category, email, "error", error="Invalid email.")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, email, "skipped")

        data: Dict[str, Any] = {}
        github_logins: Set[str] = set()

        # 1. GitHub commits search by author-email
        c_gh, gh_commits, _ = fetch_json(
            f"https://api.github.com/search/commits?q=author-email:{urllib.parse.quote(email)}&per_page=10",
            config,
            headers={"Accept": "application/vnd.github+json"},
            timeout=9,
        )
        if c_gh == 200 and isinstance(gh_commits, dict) and gh_commits.get("items"):
            repos: Set[str] = set()
            author_names: Set[str] = set()
            for item in gh_commits["items"][:10]:
                repo_full = (item.get("repository") or {}).get("full_name")
                if repo_full:
                    repos.add(repo_full)
                author_obj = item.get("author") or {}
                if author_obj.get("login"):
                    github_logins.add(author_obj["login"])
                commit_author = ((item.get("commit") or {}).get("author") or {}).get("name")
                if commit_author:
                    author_names.add(sanitize_external_text(commit_author, 80))
            data["github_commit_total_count"] = gh_commits.get("total_count", len(gh_commits["items"]))
            data["github_commit_repos"] = sorted(repos)[:10]
            data["github_commit_author_names"] = sorted(author_names)
            if github_logins:
                data["github_logins"] = sorted(github_logins)

        # 2. npm Registry search by email
        c_npm, npm_d, _ = fetch_json(
            "https://registry.npmjs.org/-/v1/search",
            config,
            params={"text": email, "size": 6},
            timeout=8,
        )
        if c_npm == 200 and isinstance(npm_d, dict) and npm_d.get("objects"):
            matched_pkgs: List[str] = []
            for obj in npm_d["objects"]:
                pkg = obj.get("package") or {}
                maints = pkg.get("maintainers") or []
                if any(str(m.get("email", "")).lower() == email for m in maints if isinstance(m, dict)):
                    matched_pkgs.append(sanitize_external_text(pkg.get("name", ""), 80))
            if matched_pkgs:
                data["npm_maintainer_packages"] = matched_pkgs

        # 3. GitLab public user search
        c_gl, gl_d, _ = fetch_json(
            "https://gitlab.com/api/v4/users",
            config,
            params={"search": email},
            timeout=8,
        )
        if c_gl == 200 and isinstance(gl_d, list) and gl_d:
            data["gitlab_matches"] = [
                {"username": u.get("username"), "name": sanitize_external_text(u.get("name", ""), 80)}
                for u in gl_d[:3]
                if isinstance(u, dict)
            ]

        return ToolResult(
            self.name,
            self.category,
            email,
            "ok" if data else "no_data",
            data=data,
        )
