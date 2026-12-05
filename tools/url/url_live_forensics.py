"""Live URL redirect-chain tracer, IDN homograph check, URLHaus/urlscan.io intel & page entity extractor."""

import re
import unicodedata
import urllib.parse
from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_json, get_session
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

TRACKING_PARAMS = {"utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid", "igshid", "si", "ref"}


def _detect_mixed_scripts(host: str) -> List[str]:
    scripts = set()
    for ch in host:
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            if name:
                scripts.add(name.split()[0])
    return sorted(scripts)


class URLLiveForensics(BaseOSINTTool):
    name = "url_redirect_and_threat_intel"
    category = "url"
    description = "Traces live redirect chains, detects IDN homographs, checks URLHaus & urlscan.io, and extracts page entities."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        raw = target.strip()
        parsed = urllib.parse.urlparse(raw)
        if not parsed.scheme or not parsed.netloc:
            return ToolResult(self.name, self.category, raw, "error", error="Invalid URL.")

        # Strip tracking params for clean canonical URL
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        clean_qs = {k: v for k, v in qs.items() if k.lower() not in TRACKING_PARAMS}
        canonical_url = urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(clean_qs, doseq=True)))

        host = parsed.hostname or ""
        scripts = _detect_mixed_scripts(host)
        homograph_risk = len(scripts) > 1 or "xn--" in host.lower()

        if config.get("offline", False):
            return ToolResult(
                self.name,
                self.category,
                raw,
                "ok",
                data={"canonical_url": canonical_url, "host": host, "idn_scripts": scripts, "homograph_risk": homograph_risk},
            )

        redirect_chain: List[Dict[str, Any]] = []
        final_url = raw
        final_host = host
        page_title = None
        ents: Dict[str, List[str]] = {"emails": [], "telegram_links": [], "analytics_ids": []}

        sess = get_session(config.get("user_agent"))
        if sess is not None:
            try:
                resp = sess.get(raw, timeout=int(config.get("request_timeout_sec", 10)), allow_redirects=True)
                for hop in resp.history:
                    redirect_chain.append({"status": hop.status_code, "url": sanitize_external_text(hop.url, 220)})
                redirect_chain.append({"status": resp.status_code, "url": sanitize_external_text(resp.url, 220)})
                final_url = resp.url
                final_host = urllib.parse.urlparse(final_url).hostname or host
                body = resp.text[:200_000] if resp.text else ""
                tm = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                if tm:
                    page_title = sanitize_external_text(re.sub(r"<[^>]+>", "", tm.group(1)), 140)
                ents = extract_entities(body)
            except Exception:
                pass

        # URLHaus exact URL check
        uh_status = "unknown"
        c_uh, uh_data, _ = fetch_json(
            "https://urlhaus-api.abuse.ch/v1/url/",
            config,
            method="POST",
            data={"url": raw},
            timeout=7,
        )
        if c_uh == 200 and isinstance(uh_data, dict):
            uh_status = "listed" if uh_data.get("query_status") == "ok" else "clean"

        # urlscan.io public search by domain
        urlscan_hits: List[Dict[str, Any]] = []
        c_us, us_data, _ = fetch_json(
            f"https://urlscan.io/api/v1/search/?q=page.domain:{urllib.parse.quote(final_host)}&size=3",
            config,
            timeout=7,
        )
        if c_us == 200 and isinstance(us_data, dict):
            for r in (us_data.get("results") or [])[:3]:
                page = r.get("page") or {}
                urlscan_hits.append({
                    "ip": page.get("ip"),
                    "asn": page.get("asn"),
                    "country": page.get("country"),
                    "server": sanitize_external_text(page.get("server", ""), 60),
                    "report": r.get("result"),
                })

        return ToolResult(
            self.name,
            self.category,
            raw,
            "ok",
            source_url=final_url,
            data={
                "canonical_url": canonical_url,
                "final_url": final_url,
                "final_host": final_host,
                "redirect_chain": redirect_chain,
                "page_title": page_title,
                "idn_scripts": scripts,
                "homograph_risk": homograph_risk,
                "urlhaus_status": uh_status,
                "urlscan_recent_snapshots": urlscan_hits,
                "extracted_emails": ents.get("emails", [])[:8],
                "telegram_handles": ents.get("telegram_links", [])[:8],
                "analytics_ids": ents.get("analytics_ids", [])[:8],
            },
        )
