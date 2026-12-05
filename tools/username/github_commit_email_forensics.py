"""GitHub commit-author email leaks, SSH/GPG keys, orgs & UTC timezone forensics."""

from collections import Counter
from datetime import datetime
import re
from typing import Any, Dict, List, Set

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class GitHubCommitEmailForensics(BaseOSINTTool):
    name = "github_commit_email_forensics"
    category = "username"
    description = "Extracts commit-author emails, SSH/GPG keys, orgs, and UTC activity pattern from GitHub."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        url = f"https://api.github.com/users/{handle}/events/public?per_page=100"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped", source_url=url)

        code, events, err = fetch_json(url, config)
        if code != 200 or not isinstance(events, list):
            return ToolResult(self.name, self.category, handle, "no_data" if code in (404, 0) else "error", source_url=url, error=err)

        leaked_emails: Set[str] = set()
        noreply_emails: Set[str] = set()
        commit_names: Set[str] = set()
        repos_touched: Set[str] = set()
        utc_hours: Counter[int] = Counter()

        for ev in events:
            repo_name = (ev.get("repo") or {}).get("name")
            if repo_name:
                repos_touched.add(repo_name)
            ts = ev.get("created_at")
            if ts:
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    utc_hours[dt.hour] += 1
                except ValueError:
                    pass
            if ev.get("type") == "PushEvent":
                for commit in (ev.get("payload") or {}).get("commits", []):
                    author = commit.get("author") or {}
                    em = (author.get("email") or "").strip().lower()
                    nm = sanitize_external_text(author.get("name") or "", 80)
                    if nm:
                        commit_names.add(nm)
                    if em and "@" in em:
                        if "noreply.github.com" in em:
                            noreply_emails.add(em)
                        else:
                            leaked_emails.add(em)

        # Fetch public SSH keys & GPG keys
        _, ssh_raw, _, _, _ = fetch_text(f"https://github.com/{handle}.keys", config, timeout=6, max_bytes=20_000)
        ssh_keys: List[str] = []
        if ssh_raw:
            for line in ssh_raw.splitlines():
                parts = line.strip().split()
                if parts and parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
                    ssh_keys.append(f"{parts[0]} ({len(parts[1])} chars)")

        _, gpg_raw, _, _, _ = fetch_text(f"https://github.com/{handle}.gpg", config, timeout=6, max_bytes=20_000)
        has_gpg = "BEGIN PGP PUBLIC KEY BLOCK" in (gpg_raw or "")

        # Fetch org memberships
        _, orgs_json, _ = fetch_json(f"https://api.github.com/users/{handle}/orgs", config, timeout=6)
        orgs = [o.get("login") for o in (orgs_json or []) if isinstance(o, dict) and o.get("login")]

        # Fetch top non-fork repos for language stack
        _, repos_json, _ = fetch_json(f"https://api.github.com/users/{handle}/repos?sort=updated&per_page=15", config, timeout=6)
        languages: Counter[str] = Counter()
        for r in (repos_json or []):
            if isinstance(r, dict) and not r.get("fork") and r.get("language"):
                languages[r["language"]] += 1

        # Infer likely sleep window (lowest 6-hour contiguous UTC activity block) -> timezone estimate
        sleep_window = None
        inferred_utc_offset = None
        if sum(utc_hours.values()) >= 8:
            best_start = min(
                range(24),
                key=lambda h: sum(utc_hours[(h + i) % 24] for i in range(6)),
            )
            sleep_window = f"{best_start:02d}:00-{(best_start + 6) % 24:02d}:00 UTC"
            # Assume typical sleep midpoint ~03:30 local time
            sleep_mid_utc = (best_start + 3) % 24
            offset = 3 - sleep_mid_utc
            if offset > 12:
                offset -= 24
            elif offset < -12:
                offset += 24
            inferred_utc_offset = f"UTC{offset:+d}"

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok",
            source_url=f"https://github.com/{handle}",
            data={
                "leaked_commit_emails": sorted(leaked_emails),
                "github_noreply_emails": sorted(noreply_emails),
                "commit_author_names": sorted(commit_names),
                "organizations": orgs,
                "ssh_public_keys": ssh_keys[:10],
                "has_gpg_key": has_gpg,
                "top_languages": dict(languages.most_common(6)),
                "recent_repos_sample": sorted(repos_touched)[:10],
                "events_sampled": len(events),
                "sleep_window_utc": sleep_window,
                "inferred_utc_offset": inferred_utc_offset,
            },
        )
