"""Maigret-inspired tagged platform checker with JSON/GraphQL APIs & strict SPA anti-false-positive verification."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import re
from typing import Any, Dict, List, Tuple

from core.http_client import fetch_json, fetch_text
from tools.base import BaseOSINTTool, ToolResult

SPA_SHELL_MARKERS = (
    "you need to enable javascript",
    "enable javascript to run this app",
    "please enable javascript",
    "just a moment...",
    "__next_error__",
    "page not found",
    "user not found",
)

# platform -> (check_url, public_url, tag, mode, neg_markers)
# mode: "json_field:<field>", "graphql_anilist", "html_strict_title"
TAGGED_PLATFORMS: Dict[str, Tuple[str, str, str, str, Tuple[str, ...]]] = {
    "Codeberg": ("https://codeberg.org/api/v1/users/{u}", "https://codeberg.org/{u}", "coding", "json_field:username", ()),
    "Habr": ("https://habr.com/kek/v2/users/{u}/card", "https://habr.com/ru/users/{u}/", "ru_cis", "json_field:alias", ()),
    "VC.ru": ("https://api.vc.ru/v2.31/subsite?uri=u/{u}", "https://vc.ru/u/{u}", "ru_cis", "json_osnova", ()),
    "DTF": ("https://api.dtf.ru/v2.31/subsite?uri=u/{u}", "https://dtf.ru/u/{u}", "ru_cis", "json_osnova", ()),
    "GitFlic": ("https://gitflic.ru/user/{u}", "https://gitflic.ru/user/{u}", "ru_cis", "html_strict_title", ("пользователь не найден", "404")),
    "Pikabu": ("https://pikabu.ru/@{u}", "https://pikabu.ru/@{u}", "ru_cis", "html_strict_title", ("пользователь не найден", "страница не найдена")),
    "SourceHut": ("https://sr.ht/~{u}/", "https://sr.ht/~{u}/", "coding", "html_strict_title", ("404 not found", "no such user")),
    "AniList": ("https://graphql.anilist.co", "https://anilist.co/user/{u}/", "media", "graphql_anilist", ()),
    "Warpcast": ("https://api.warpcast.com/v2/user-by-username?username={u}", "https://warpcast.com/{u}", "web3", "json_warpcast", ()),
    "Modrinth": ("https://api.modrinth.com/v2/user/{u}", "https://modrinth.com/user/{u}", "gaming", "json_field:username", ()),
    "MyAnimeList": ("https://myanimelist.net/profile/{u}", "https://myanimelist.net/profile/{u}", "media", "html_strict_title", ("404 not found", "invalid username")),
    "Letterboxd": ("https://letterboxd.com/{u}/", "https://letterboxd.com/{u}/", "media", "html_strict_title", ("sorry, we can't find", "page not found")),
    "LastFM": ("https://www.last.fm/user/{u}", "https://www.last.fm/user/{u}", "media", "html_strict_title", ("page not found", "user not found")),
    "Genius": ("https://genius.com/{u}", "https://genius.com/{u}", "media", "html_strict_title", ("oops! page not found",)),
    "ItchIO": ("https://{u}.itch.io", "https://{u}.itch.io", "gaming", "html_strict_title", ("nothing found", "doesn't exist")),
    "npm_user": ("https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1", "https://www.npmjs.com/~{u}", "coding", "json_npm", ()),
    "PyPI_user": ("https://pypi.org/user/{u}/", "https://pypi.org/user/{u}/", "coding", "html_strict_title", ("page not found", "404")),
    "Keyoxide": ("https://keyoxide.org/api/0/profile/fetch?query={u}", "https://keyoxide.org/{u}", "infosec", "json_keyoxide", ()),
    "Gitee": ("https://gitee.com/api/v5/users/{u}", "https://gitee.com/{u}", "coding", "json_field:login", ()),
}


def _html_has_positive_handle(body: str, final_url: str, handle: str) -> bool:
    """Verify HTML actually represents a user profile for `handle` and NOT an empty SPA shell."""
    low_body = body.lower()
    if any(m in low_body for m in SPA_SHELL_MARKERS) and len(body) < 8000:
        return False
    h_low = handle.lower()
    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    og_m = re.search(r'<meta[^>]+property=["\']og:title["\'][^>]+content=["\']([^"\']+)', body, re.I)
    can_m = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)', body, re.I)
    signals = " ".join([
        title_m.group(1) if title_m else "",
        og_m.group(1) if og_m else "",
        can_m.group(1) if can_m else "",
        final_url,
    ]).lower()
    return h_low in signals


def _check_tagged(
    platform: str,
    spec: Tuple[str, str, str, str, Tuple[str, ...]],
    handle: str,
    config: Dict[str, Any],
) -> Tuple[str, str, str, bool, str]:
    api_tmpl, pub_tmpl, tag, mode, negs = spec
    check_url = api_tmpl.format(u=handle)
    pub_url = pub_tmpl.format(u=handle)
    timeout = min(7, int(config.get("request_timeout_sec", 10)))

    if mode == "graphql_anilist":
        c, d, _ = fetch_json(
            check_url,
            config,
            method="POST",
            json_body={"query": "query ($n: String) { User(name: $n) { id name } }", "variables": {"n": handle}},
            timeout=timeout,
        )
        ok = c == 200 and isinstance(d, dict) and bool(((d.get("data") or {}).get("User") or {}).get("id"))
        return platform, tag, pub_url, ok, "api_verified"

    if mode.startswith("json"):
        c, d, _ = fetch_json(check_url, config, timeout=timeout)
        if c != 200 or not isinstance(d, dict):
            return platform, tag, pub_url, False, ""
        if mode.startswith("json_field:"):
            field = mode.split(":", 1)[1]
            return platform, tag, pub_url, str(d.get(field, "")).lower() == handle.lower(), "api_verified"
        if mode == "json_osnova":
            res = d.get("result") or {}
            return platform, tag, pub_url, bool(res.get("id")), "api_verified"
        if mode == "json_warpcast":
            u = ((d.get("result") or {}).get("user") or {})
            return platform, tag, pub_url, str(u.get("username", "")).lower() == handle.lower(), "api_verified"
        if mode == "json_npm":
            return platform, tag, pub_url, bool(d.get("total")), "api_verified"
        if mode == "json_keyoxide":
            return platform, tag, pub_url, d.get("status") == "ok", "api_verified"
        return platform, tag, pub_url, False, ""

    code, body, _, final_url, err = fetch_text(check_url, config, timeout=timeout, max_bytes=90_000)
    if err or code != 200 or not body:
        return platform, tag, pub_url, False, ""
    low = body.lower()
    if any(m in low for m in negs):
        return platform, tag, pub_url, False, ""
    if not _html_has_positive_handle(body, final_url, handle):
        return platform, tag, pub_url, False, ""
    return platform, tag, pub_url, True, "html_title_verified"


class UsernameMaigretTaggedPlatforms(BaseOSINTTool):
    name = "username_maigret_tagged_platforms"
    category = "username"
    description = "Maigret-inspired tagged check across coding, infosec, RU/CIS, web3, gaming & media with API/SPA verification."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped")

        found: Dict[str, str] = {}
        hits_by_tag: Dict[str, List[str]] = {}
        verification_methods: Dict[str, str] = {}

        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(_check_tagged, p, s, handle, config) for p, s in TAGGED_PLATFORMS.items()]
            for fut in as_completed(futs):
                plat, tag, url, ok, vmethod = fut.result()
                if ok:
                    found[plat] = url
                    hits_by_tag.setdefault(tag, []).append(plat)
                    verification_methods[plat] = vmethod

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok" if found else "no_data",
            data={
                "found_profiles": dict(sorted(found.items())),
                "hits_by_tag": {k: sorted(v) for k, v in sorted(hits_by_tag.items())},
                "verification_methods": verification_methods,
                "checked_count": len(TAGGED_PLATFORMS),
            },
        )
