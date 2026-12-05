"""Structured robots.txt (Disallow/Sitemap) & RFC 9116 security.txt field parser."""

import re
from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class SecurityAndRobotsTxt(BaseOSINTTool):
    name = "domain_security_robots"
    category = "domain"
    description = "Parses robots.txt (Disallow paths & Sitemaps) and RFC 9116 security.txt (Contacts, PGP, Hiring, Policy)."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped")

        data: Dict[str, Any] = {}

        # 1. robots.txt structured parse
        c_rob, rob_txt, _, _, _ = fetch_text(f"https://{domain}/robots.txt", config, timeout=6, max_bytes=80_000)
        if c_rob == 200 and rob_txt and "<html" not in rob_txt[:200].lower():
            disallows: List[str] = []
            sitemaps: List[str] = []
            for line in rob_txt.splitlines():
                clean = line.split("#", 1)[0].strip()
                if not clean or ":" not in clean:
                    continue
                k, v = clean.split(":", 1)
                kl = k.strip().lower()
                val = sanitize_external_text(v.strip(), 140)
                if kl == "disallow" and val:
                    disallows.append(val)
                elif kl == "sitemap" and val:
                    sitemaps.append(val)
            data["robots_disallow_paths"] = sorted(set(disallows))[:30]
            data["robots_sitemaps"] = sorted(set(sitemaps))[:10]

        # 2. security.txt (/.well-known/security.txt or /security.txt)
        sec_raw = ""
        for spath in ("/.well-known/security.txt", "/security.txt"):
            c_sec, stxt, _, _, _ = fetch_text(f"https://{domain}{spath}", config, timeout=6, max_bytes=30_000)
            if c_sec == 200 and stxt and ("contact:" in stxt.lower() or "policy:" in stxt.lower()):
                sec_raw = stxt
                break

        if sec_raw:
            sec_fields: Dict[str, List[str]] = {}
            for line in sec_raw.splitlines():
                clean = line.strip()
                if not clean or clean.startswith("#") or ":" not in clean:
                    continue
                k, v = clean.split(":", 1)
                kl = k.strip().lower()
                if kl in {"contact", "encryption", "policy", "acknowledgments", "hiring", "canonical", "expires", "preferred-languages"}:
                    sec_fields.setdefault(kl, []).append(sanitize_external_text(v.strip(), 160))
            data["security_txt_fields"] = sec_fields
            ents = extract_entities(sec_raw)
            if ents["emails"]:
                data["extracted_emails"] = ents["emails"][:6]

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok" if data else "no_data",
            source_url=f"https://{domain}/robots.txt",
            data=data,
        )
