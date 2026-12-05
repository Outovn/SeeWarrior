"""Bio-link & profile README aggregator (Linktree, Bento.me, About.me, GitHub profile README)."""

import re
from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class UsernameLinkAggregatorScraper(BaseOSINTTool):
    name = "username_link_aggregator_scraper"
    category = "username"
    description = "Extracts self-declared outbound links, socials, emails & wallets from Linktree, Bento.me, About.me & GitHub profile README."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped")

        sources_found: List[str] = []
        raw_texts: List[str] = []

        # 1. Linktree
        c_lt, lt_body, _, _, _ = fetch_text(f"https://linktr.ee/{handle}", config, timeout=7, max_bytes=160_000)
        if c_lt == 200 and lt_body and "doesn't exist" not in lt_body.lower():
            sources_found.append("Linktree")
            hrefs = re.findall(r'href="(https?://[^"]+)"', lt_body)
            raw_texts.extend(h for h in hrefs if "linktr.ee" not in h.lower() and "onetrust" not in h.lower())

        # 2. Bento.me
        c_bn, bn_body, _, _, _ = fetch_text(f"https://bento.me/{handle}", config, timeout=7, max_bytes=160_000)
        if c_bn == 200 and bn_body and "page not found" not in bn_body.lower():
            sources_found.append("Bento.me")
            raw_texts.extend(re.findall(r'https?://[^\s"<>\\]+', bn_body))

        # 3. About.me
        c_ab, ab_body, _, _, _ = fetch_text(f"https://about.me/{handle}", config, timeout=7, max_bytes=120_000)
        if c_ab == 200 and ab_body and "404" not in ab_body[:1500].lower():
            sources_found.append("About.me")
            raw_texts.append(sanitize_external_text(re.sub(r"<[^>]+>", " ", ab_body), 6000))

        # 4. GitHub Profile README (<user>/<user>/README.md)
        for branch in ("main", "master"):
            c_rm, rm_body, _, _, _ = fetch_text(
                f"https://raw.githubusercontent.com/{handle}/{handle}/{branch}/README.md",
                config,
                timeout=6,
                max_bytes=60_000,
            )
            if c_rm == 200 and rm_body:
                sources_found.append(f"GitHub_Profile_README({branch})")
                raw_texts.append(sanitize_external_text(rm_body, 6000))
                break

        if not sources_found:
            return ToolResult(self.name, self.category, handle, "no_data")

        combined = "\n".join(raw_texts)
        ents = extract_entities(combined)
        outbound_urls = [
            sanitize_external_text(u, 180)
            for u in ents["urls"]
            if not any(cdn in u.lower() for cdn in ("w3.org", "schema.org", "cloudfront.net", "linktr.ee", "bento.me", "shields.io"))
        ]

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok",
            data={
                "sources_found": sources_found,
                "outbound_urls": sorted(set(outbound_urls))[:25],
                "emails": ents["emails"][:10],
                "telegram_handles": ents["telegram_links"][:10],
                "verified_domains": ents["domains"][:12],
                "crypto_addresses": (ents["btc_addresses"] + ents["eth_addresses"] + ents["tron_addresses"] + ents["ton_addresses"])[:8],
            },
        )
