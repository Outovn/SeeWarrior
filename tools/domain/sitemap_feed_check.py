"""XML Sitemap parser extracting child sitemaps, URL counts, and high-value path categories."""

import re
from typing import Any, Dict, List

from core.http_client import fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

INTERESTING_PATH_RE = re.compile(r"/(?:admin|api|auth|team|staff|about|contact|career|jobs|docs|partner|investor|press|legal)", re.I)


class SitemapFeedCheck(BaseOSINTTool):
    name = "domain_sitemap_feed_check"
    category = "domain"
    description = "Parses /sitemap.xml and /sitemap_index.xml to count indexed URLs, child sitemaps, and notable endpoints."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped")

        locs: List[str] = []
        discovered_files: List[str] = []
        for path in ("/sitemap.xml", "/sitemap_index.xml"):
            url = f"https://{domain}{path}"
            code, body, _, _, _ = fetch_text(url, config, timeout=7, max_bytes=250_000)
            if code == 200 and "<loc>" in body.lower():
                discovered_files.append(url)
                found = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body, re.I)
                locs.extend(sanitize_external_text(u, 180) for u in found[:250])

        if not discovered_files:
            return ToolResult(self.name, self.category, domain, "no_data")

        child_sitemaps = [u for u in locs if u.lower().endswith((".xml", ".xml.gz"))]
        page_urls = [u for u in locs if u not in child_sitemaps]
        interesting_urls = [u for u in page_urls if INTERESTING_PATH_RE.search(u)]

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            source_url=discovered_files[0],
            data={
                "sitemap_files": discovered_files,
                "total_locs_sampled": len(locs),
                "child_sitemaps": child_sitemaps[:15],
                "interesting_urls": interesting_urls[:20],
                "sample_page_urls": page_urls[:15],
            },
        )
