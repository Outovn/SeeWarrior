"""Multi-source passive subdomain enumeration (crt.sh + CertSpotter + HackerTarget + OTX) with role tagging."""

import re
from typing import Any, Dict, List, Set

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

ROLE_PATTERNS = {
    "admin_panel": r"(?:^|\.)(admin|panel|cpanel|plesk|webmail|dashboard|manage|console)\.",
    "dev_staging": r"(?:^|\.)(dev|stage|staging|test|qa|uat|sandbox|beta|alpha|preprod)\.",
    "api_backend": r"(?:^|\.)(api|graphql|grpc|gateway|auth|sso|oauth|id)\.",
    "remote_vpn": r"(?:^|\.)(vpn|remote|rdp|citrix|ssh|bastion|proxy|portal)\.",
    "mail_infra": r"(?:^|\.)(mail|smtp|imap|pop|mx\d*|autodiscover)\.",
}


class CrtShSubdomains(BaseOSINTTool):
    name = "domain_crtsh_subdomains"
    category = "domain"
    description = "Aggregates subdomains from crt.sh, CertSpotter, HackerTarget, and OTX, and classifies their roles."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        crt_url = f"https://crt.sh/?q=%.{domain}&output=json"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped", source_url=crt_url)

        subs: Set[str] = set()
        sources: List[str] = []

        # 1. crt.sh
        c1, crt_data, _ = fetch_json(crt_url, config, timeout=12)
        if c1 == 200 and isinstance(crt_data, list):
            sources.append("crt.sh")
            for row in crt_data[:300]:
                for name in str(row.get("name_value", "")).splitlines():
                    clean = name.strip().lower().lstrip("*.")
                    if clean.endswith(domain):
                        subs.add(clean)

        # 2. CertSpotter public issuance API
        c2, cs_data, _ = fetch_json(
            f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
            config,
            timeout=9,
        )
        if c2 == 200 and isinstance(cs_data, list):
            sources.append("CertSpotter")
            for item in cs_data[:200]:
                for d in item.get("dns_names", []) or []:
                    clean = str(d).strip().lower().lstrip("*.")
                    if clean.endswith(domain):
                        subs.add(clean)

        # 3. HackerTarget hostsearch
        c3, ht_body, _, _, _ = fetch_text(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            config,
            timeout=8,
            max_bytes=80_000,
        )
        if c3 == 200 and ht_body and not ht_body.startswith(("error ", "API count exceeded")):
            sources.append("HackerTarget")
            for line in ht_body.splitlines()[:200]:
                host = line.split(",", 1)[0].strip().lower()
                if host.endswith(domain):
                    subs.add(host)

        # 4. OTX passive DNS
        c4, otx_data, _ = fetch_json(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            config,
            timeout=8,
        )
        if c4 == 200 and isinstance(otx_data, dict):
            rows = otx_data.get("passive_dns") or []
            if rows:
                sources.append("OTX")
            for r in rows[:200]:
                h = sanitize_external_text(str(r.get("hostname", "")), 140).lower().lstrip("*.")
                if h.endswith(domain):
                    subs.add(h)

        sorted_subs = sorted(subs)
        interesting: Dict[str, List[str]] = {}
        for role, pat in ROLE_PATTERNS.items():
            matched = [s for s in sorted_subs if re.search(pat, s)]
            if matched:
                interesting[role] = matched[:15]

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok" if sorted_subs else "no_data",
            source_url=crt_url,
            data={
                "subdomains": sorted_subs[:80],
                "total_discovered": len(sorted_subs),
                "interesting_roles": interesting,
                "sources_used": sources,
            },
        )
