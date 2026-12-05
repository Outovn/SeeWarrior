"""High-accuracy public username checker with false-positive suppression & bio/link extraction."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any, Dict, List, Tuple

from core.entity_extractor import extract_entities
from core.http_client import fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

# Each entry: (url_template, mode, negative_markers)
# mode: "json_non_null", "json_exists", "html_check"
PLATFORM_SPECS: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
    "GitHub": ("https://api.github.com/users/{u}", "json_exists", ()),
    "GitLab": ("https://gitlab.com/api/v4/users?username={u}", "json_nonempty_list", ()),
    "Bitbucket": ("https://bitbucket.org/{u}/", "html_check", ("page not found", "repository not found")),
    "Reddit": ("https://www.reddit.com/user/{u}/about.json", "json_reddit", ()),
    "HackerNews": ("https://hacker-news.firebaseio.com/v0/user/{u}.json", "json_non_null", ()),
    "Bluesky": ("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social", "json_exists", ()),
    "MastodonSocial": ("https://mastodon.social/api/v1/accounts/lookup?acct={u}", "json_exists", ()),
    "Keybase": ("https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}", "json_keybase", ()),
    "DevTo": ("https://dev.to/api/users/by_username?url={u}", "json_exists", ()),
    "Medium": ("https://medium.com/@{u}", "html_check", ("page not found", "404", "user deactivated")),
    "PyPI": ("https://pypi.org/user/{u}/", "html_check", ("page not found", "404")),
    "npm": ("https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1", "json_npm", ()),
    "DockerHub": ("https://hub.docker.com/v2/users/{u}/", "json_exists", ()),
    "HuggingFace": ("https://huggingface.co/api/users/{u}/overview", "json_exists", ()),
    "CodePen": ("https://codepen.io/{u}", "html_check", ("404", "sorry, couldn't find")),
    "Replit": ("https://replit.com/@{u}", "html_check", ("not found", "404")),
    "Kaggle": ("https://www.kaggle.com/{u}", "html_check", ("page not found", "we couldn't find")),
    "CratesIO": ("https://crates.io/api/v1/users/{u}", "json_exists", ()),
    "RubyGems": ("https://rubygems.org/api/v1/profiles/{u}.json", "json_exists", ()),
    "ChessCom": ("https://api.chess.com/pub/player/{u}", "json_exists", ()),
    "Lichess": ("https://lichess.org/api/user/{u}", "json_exists", ()),
    "Codeforces": ("https://codeforces.com/api/user.info?handles={u}", "json_cf", ()),
    "Scratch": ("https://api.scratch.mit.edu/users/{u}", "json_exists", ()),
    "Pastebin": ("https://pastebin.com/u/{u}", "html_check", ("not found", "unknown user")),
    "Gravatar": ("https://en.gravatar.com/{u}.json", "json_exists", ()),
    "Linktree": ("https://linktr.ee/{u}", "html_check", ("the page you're looking for doesn't exist", "page not found")),
    "Steam": ("https://steamcommunity.com/id/{u}", "html_check", ("the specified profile could not be found",)),
    "Twitch": ("https://www.twitch.tv/{u}", "html_check", ("unless you've got a time machine",)),
    "YouTube": ("https://www.youtube.com/@{u}", "html_check", ("404 not found", "this page isn't available")),
    "Telegram": ("https://t.me/{u}", "html_tg", ()),
    "TikTok": ("https://www.tiktok.com/@{u}", "html_check", ("couldn't find this account",)),
    "VK": ("https://vk.com/{u}", "html_check", ("404 not found", "страница не найдена", "page not found")),
    "Patreon": ("https://www.patreon.com/{u}", "html_check", ("page not found", "404")),
    "Substack": ("https://{u}.substack.com", "html_check", ("page not found", "no publication")),
    "SoundCloud": ("https://soundcloud.com/{u}", "html_check", ("we can't find that user",)),
    "Vimeo": ("https://vimeo.com/{u}", "html_check", ("page not found", "sorry, we couldn't find")),
    "Dribbble": ("https://dribbble.com/{u}", "html_check", ("whoops, that page is gone",)),
    "Behance": ("https://www.behance.net/{u}", "html_check", ("page not found",)),
    "ArchiveOrg": ("https://archive.org/details/@{u}", "html_check", ("cannot find account", "item cannot be found")),
    "SourceForge": ("https://sourceforge.net/u/{u}/profile/", "html_check", ("404", "whoops")),
    "Launchpad": ("https://api.launchpad.net/1.0/~{u}", "json_exists", ()),
    "TryHackMe": ("https://tryhackme.com/api/user/exist/{u}", "json_thm", ()),
    "Duolingo": ("https://www.duolingo.com/2017-06-30/users?username={u}", "json_duolingo", ()),
    "Roblox": ("https://www.roblox.com/users/profile?username={u}", "html_check", ("page cannot be found", "404")),
}

PUBLIC_PROFILE_URL: Dict[str, str] = {
    "GitHub": "https://github.com/{u}",
    "GitLab": "https://gitlab.com/{u}",
    "Reddit": "https://www.reddit.com/user/{u}",
    "HackerNews": "https://news.ycombinator.com/user?id={u}",
    "Bluesky": "https://bsky.app/profile/{u}.bsky.social",
    "MastodonSocial": "https://mastodon.social/@{u}",
    "Keybase": "https://keybase.io/{u}",
    "DevTo": "https://dev.to/{u}",
    "npm": "https://www.npmjs.com/~{u}",
    "DockerHub": "https://hub.docker.com/u/{u}",
    "HuggingFace": "https://huggingface.co/{u}",
    "CratesIO": "https://crates.io/users/{u}",
    "RubyGems": "https://rubygems.org/profiles/{u}",
    "ChessCom": "https://www.chess.com/member/{u}",
    "Lichess": "https://lichess.org/@/{u}",
    "Codeforces": "https://codeforces.com/profile/{u}",
    "Scratch": "https://scratch.mit.edu/users/{u}/",
    "Gravatar": "https://en.gravatar.com/{u}",
    "Launchpad": "https://launchpad.net/~{u}",
    "TryHackMe": "https://tryhackme.com/p/{u}",
    "Duolingo": "https://www.duolingo.com/profile/{u}",
}


def _check_one(platform: str, spec: Tuple[str, str, Tuple[str, ...]], handle: str, config: Dict[str, Any]) -> Tuple[str, str, bool, Dict[str, Any]]:
    tmpl, mode, neg_markers = spec
    api_url = tmpl.format(u=handle)
    public_url = PUBLIC_PROFILE_URL.get(platform, tmpl).format(u=handle)
    code, body, _, final_url, err = fetch_text(api_url, config, timeout=min(7, int(config.get("request_timeout_sec", 10))), max_bytes=120_000)
    if err or code != 200 or not body:
        return platform, public_url, False, {}

    meta: Dict[str, Any] = {}
    low = body.lower()
    if mode.startswith("json"):
        import json
        try:
            obj = json.loads(body)
        except Exception:
            return platform, public_url, False, {}
        if mode == "json_non_null":
            if obj is None:
                return platform, public_url, False, {}
            if isinstance(obj, dict) and obj.get("about"):
                meta["bio"] = sanitize_external_text(str(obj.get("about")), 200)
        elif mode == "json_nonempty_list":
            if not isinstance(obj, list) or not obj:
                return platform, public_url, False, {}
            meta["name"] = sanitize_external_text(str(obj[0].get("name", "")), 100)
        elif mode == "json_reddit":
            d = (obj or {}).get("data") or {}
            if not d or d.get("is_suspended"):
                return platform, public_url, False, {}
            meta["total_karma"] = d.get("total_karma")
        elif mode == "json_keybase":
            them = ((obj or {}).get("them") or [None])[0]
            if not them:
                return platform, public_url, False, {}
        elif mode == "json_npm":
            if not (obj or {}).get("total"):
                return platform, public_url, False, {}
        elif mode == "json_cf":
            if (obj or {}).get("status") != "OK":
                return platform, public_url, False, {}
        elif mode == "json_thm":
            if not (obj or {}).get("exists"):
                return platform, public_url, False, {}
        elif mode == "json_duolingo":
            users = (obj or {}).get("users") or []
            if not users:
                return platform, public_url, False, {}
            meta["name"] = sanitize_external_text(str(users[0].get("name", "")), 80)
        elif mode == "json_exists":
            if isinstance(obj, dict) and (obj.get("error") or obj.get("status") == 404):
                return platform, public_url, False, {}
            if isinstance(obj, dict):
                for k in ("name", "displayName", "fullname", "bio", "description", "location", "website", "blog"):
                    if obj.get(k):
                        meta[k] = sanitize_external_text(str(obj[k]), 180)
        return platform, public_url, True, meta

    if mode == "html_tg":
        if "tgme_page_title" not in body:
            return platform, public_url, False, {}
        t = re.search(r'<div class="tgme_page_title"[^>]*><span[^>]*>(.*?)</span>', body, re.S)
        if t:
            meta["title"] = sanitize_external_text(re.sub(r"<[^>]+>", "", t.group(1)), 120)
        return platform, public_url, True, meta

    for m in neg_markers:
        if m in low:
            return platform, public_url, False, {}
    # Positive SPA/redirect check: require handle in title/og:title/canonical/final_url
    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    og_t = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)', body, re.I)
    can_m = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)', body, re.I)
    check_blob = " ".join([
        title_m.group(1) if title_m else "",
        og_t.group(1) if og_t else "",
        can_m.group(1) if can_m else "",
        final_url,
    ]).lower()
    if handle.lower() not in check_blob:
        return platform, public_url, False, {}
    if og_t:
        meta["og_title"] = sanitize_external_text(og_t.group(1), 120)
    return platform, public_url, True, meta


class PublicUsernameChecker(BaseOSINTTool):
    name = "public_username_checker"
    category = "username"
    description = "Checks 44 public platforms with false-positive suppression and metadata/link extraction."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        candidate_urls = {p: PUBLIC_PROFILE_URL.get(p, s[0]).format(u=handle) for p, s in PLATFORM_SPECS.items()}
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped", data={"candidate_urls": candidate_urls})

        found: Dict[str, str] = {}
        profile_metadata: Dict[str, Dict[str, Any]] = {}
        verification_methods: Dict[str, str] = {}
        extracted_text_chunks: List[str] = []

        with ThreadPoolExecutor(max_workers=16) as pool:
            futs = [pool.submit(_check_one, p, spec, handle, config) for p, spec in PLATFORM_SPECS.items()]
            for fut in as_completed(futs):
                platform, url, exists, meta = fut.result()
                if exists:
                    found[platform] = url
                    verification_methods[platform] = "api_verified" if PLATFORM_SPECS[platform][1].startswith("json") else "html_title_verified"
                    if meta:
                        profile_metadata[platform] = meta
                        extracted_text_chunks.extend(str(v) for v in meta.values())

        ents = extract_entities(" ".join(extracted_text_chunks))
        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok" if found else "no_data",
            data={
                "found_profiles": dict(sorted(found.items())),
                "found_count": len(found),
                "checked_count": len(PLATFORM_SPECS),
                "verification_methods": verification_methods,
                "profile_metadata": profile_metadata,
                "emails": ents["emails"],
                "telegram_handles": ents["telegram_links"] + [h.lstrip("@") for h in ents["handles"]],
                "verified_domains": ents["domains"],
            },
        )
