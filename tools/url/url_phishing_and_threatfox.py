"""URL phishing & IoC checks across OpenPhish, Abuse.ch ThreatFox, and PhishStats with exact host/path matching."""

import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text, sanitize_structure
from tools.base import BaseOSINTTool, ToolResult

SHARED_URL_PLATFORMS = {
    "t.me", "telegram.me", "github.com", "gist.github.com", "youtube.com",
    "youtu.be", "vk.com", "linktr.ee", "pastebin.com", "docs.google.com",
    "drive.google.com", "bit.ly", "tinyurl.com", "pages.dev", "netlify.app",
    "vercel.app", "github.io",
}


def _url_matches_target(candidate_url: str, target_raw: str, target_host: str, target_path: str) -> bool:
    try:
        cp = urllib.parse.urlparse(candidate_url.strip())
    except Exception:
        return False
    chost = (cp.hostname or "").lower()
    thost = target_host.lower()
    if chost != thost:
        return False
    if thost in SHARED_URL_PLATFORMS:
        clean_tpath = target_path.strip("/").lower()
        clean_cpath = (cp.path or "").strip("/").lower()
        if not clean_tpath:
            return target_raw.lower() == candidate_url.strip().lower()
        # Require exact path prefix (e.g., t.me/s/chan or t.me/chan, NOT unrelated channels on t.me)
        return clean_cpath == clean_tpath or clean_cpath.startswith(clean_tpath + "/")
    return True


class URLPhishingAndThreatFox(BaseOSINTTool):
    name = "url_openphish_threatfox_sslbl"
    category = "url"
    description = "Checks target URL against OpenPhish, Abuse.ch ThreatFox, and PhishStats using exact host/path matching."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        raw = target.strip()
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or "").lower()
        if not host:
            return ToolResult(self.name, self.category, raw, "error", error="Invalid URL.")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, raw, "skipped")

        data: Dict[str, Any] = {}
        threat_matches: List[str] = []
        tpath = parsed.path or ""

        # 1. OpenPhish feed (exact host + path check for shared platforms)
        c_op, op_txt, _, _, _ = fetch_text("https://openphish.com/feed.txt", config, timeout=8, max_bytes=350_000)
        if c_op == 200 and op_txt:
            matched = [
                sanitize_external_text(u, 180)
                for u in op_txt.splitlines()
                if _url_matches_target(u, raw, host, tpath)
            ]
            data["openphish_listed"] = bool(matched)
            if matched:
                data["openphish_urls"] = matched[:5]
                threat_matches.append("OpenPhish:phishing_url")

        # 2. ThreatFox IoC search (exact URL for shared platforms, else host/URL)
        search_term = raw if host in SHARED_URL_PLATFORMS else host
        c_tf, tf, _ = fetch_json(
            "https://threatfox-api.abuse.ch/api/v1/",
            config,
            method="POST",
            json_body={"query": "search_ioc", "search_term": search_term},
            timeout=8,
        )
        if c_tf == 200 and isinstance(tf, dict) and tf.get("query_status") == "ok" and tf.get("data"):
            valid_iocs = []
            for item in tf["data"][:10]:
                ioc_val = str(item.get("ioc", ""))
                if host in SHARED_URL_PLATFORMS:
                    if _url_matches_target(ioc_val, raw, host, tpath):
                        valid_iocs.append(item)
                else:
                    valid_iocs.append(item)
            if valid_iocs:
                data["threatfox_iocs"] = sanitize_structure(valid_iocs[:5])
                threat_matches.append(f"ThreatFox:{len(valid_iocs)}_iocs")

        # 3. PhishStats public API — query with ://{host}/ AND strictly validate parsed hostname!
        c_ps, ps, _ = fetch_json(
            f"https://phishstats.info:2096/api/phishing?_where=(url,like,~://{urllib.parse.quote(host)}/~)&_size=15",
            config,
            timeout=8,
        )
        if c_ps == 200 and isinstance(ps, list) and ps:
            exact_hits = [
                {
                    "url": sanitize_external_text(x.get("url", ""), 160),
                    "score": x.get("score"),
                    "date": x.get("date"),
                }
                for x in ps
                if isinstance(x, dict) and _url_matches_target(str(x.get("url", "")), raw, host, tpath)
            ]
            if exact_hits:
                data["phishstats_hits"] = exact_hits[:5]
                threat_matches.append(f"PhishStats:{len(exact_hits)}_records")

        if threat_matches:
            data["threat_matches"] = sorted(set(threat_matches))

        return ToolResult(self.name, self.category, raw, "ok" if data else "no_data", data=data)
