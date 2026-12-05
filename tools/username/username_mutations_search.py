"""Intelligent handle mutation generator + live Fediverse/Bluesky/GitLab/Wayback lookup."""

import re
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


def generate_handle_mutations(handle: str) -> List[str]:
    base = re.sub(r"[^a-zA-Z0-9_.-]", "", handle.strip().lstrip("@"))
    no_digits = re.sub(r"\d+$", "", base)
    variants = {
        base,
        base.replace("_", "."),
        base.replace(".", "_"),
        base.replace("_", ""),
        base.replace("-", ""),
        f"{base}_",
        f"_{base}",
        f"{base}dev",
        f"the{base}",
    }
    if no_digits and no_digits != base:
        variants.add(no_digits)
    return sorted(v for v in variants if len(v) >= 3)[:12]


class UsernameMutationGenerator(BaseOSINTTool):
    name = "username_mutation_generator"
    category = "username"
    description = "Generates OSINT handle mutations and searches Bluesky actor directory + Wayback mentions."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        mutations = generate_handle_mutations(handle)
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "ok", data={"handle_mutations": mutations})

        bsky_matches: List[Dict[str, str]] = []
        code, bdata, _ = fetch_json(
            "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors",
            config,
            params={"q": handle, "limit": 5},
            timeout=7,
        )
        if code == 200 and isinstance(bdata, dict):
            for actor in bdata.get("actors", [])[:5]:
                bsky_matches.append({
                    "handle": sanitize_external_text(actor.get("handle", ""), 80),
                    "displayName": sanitize_external_text(actor.get("displayName", ""), 80),
                    "did": actor.get("did", ""),
                })

        mastodon_matches: List[str] = []
        code, mdata, _ = fetch_json(
            "https://mastodon.social/api/v2/search",
            config,
            params={"q": handle, "type": "accounts", "limit": 5},
            timeout=7,
        )
        if code == 200 and isinstance(mdata, dict):
            for acc in mdata.get("accounts", [])[:5]:
                acct = sanitize_external_text(acc.get("acct", ""), 80)
                if acct:
                    mastodon_matches.append(acct)

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok",
            data={
                "handle_mutations": mutations,
                "bluesky_actor_matches": bsky_matches,
                "mastodon_directory_matches": mastodon_matches,
            },
        )
