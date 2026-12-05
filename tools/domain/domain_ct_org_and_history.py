"""RSS/Atom author & CMS username miner + Wayback earliest/latest archive age profiler."""

import re
from typing import Any, Dict, List, Set

from core.entity_extractor import extract_entities
from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class DomainFeedsAndArchiveAge(BaseOSINTTool):
    name = "domain_feeds_and_archive_age"
    category = "domain"
    description = "Mines RSS/Atom feeds for author usernames/emails and queries Wayback CDX for earliest/latest archive dates."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped")

        authors: Set[str] = set()
        feed_emails: Set[str] = set()
        feed_url_hit = None

        for path in ("/feed", "/feed/", "/rss.xml", "/atom.xml"):
            url = f"https://{domain}{path}"
            code, body, _, _, _ = fetch_text(url, config, timeout=6, max_bytes=120_000)
            if code == 200 and ("<rss" in body.lower() or "<feed" in body.lower()):
                feed_url_hit = url
                for tag in re.findall(r"<(?:dc:creator|author|name)>(?:<!\[CDATA\[)?([^<\]]{2,80})", body, re.I):
                    authors.add(sanitize_external_text(tag, 80))
                ents = extract_entities(body)
                feed_emails.update(ents["emails"][:8])
                break

        # Earliest & latest Wayback archive timestamps
        first_seen = None
        last_seen = None
        c1, r1, _ = fetch_json(
            f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&fl=timestamp&limit=1",
            config,
            timeout=8,
        )
        if c1 == 200 and isinstance(r1, list) and len(r1) > 1:
            first_seen = str(r1[1][0])

        c2, r2, _ = fetch_json(
            f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&fl=timestamp&limit=-1",
            config,
            timeout=8,
        )
        if c2 == 200 and isinstance(r2, list) and len(r2) > 1:
            last_seen = str(r2[1][0])

        data: Dict[str, Any] = {
            "feed_discovered": feed_url_hit,
            "feed_authors": sorted(authors)[:15],
            "extracted_emails": sorted(feed_emails)[:8],
            "wayback_first_capture": first_seen,
            "wayback_last_capture": last_seen,
        }
        has_any = bool(feed_url_hit or first_seen or last_seen)
        return ToolResult(self.name, self.category, domain, "ok" if has_any else "no_data", data=data)
