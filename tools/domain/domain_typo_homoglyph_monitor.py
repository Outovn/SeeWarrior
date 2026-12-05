"""Defensive brand-impersonation / typosquatting lookalike domain generator + live DNS check."""

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List

from core.http_client import doh_resolve
from tools.base import BaseOSINTTool, ToolResult

HOMOGLYPH_SWAPS = {"o": "0", "l": "1", "i": "1", "a": "4", "e": "3", "s": "5"}
SHARED_HOSTING_PARENTS = {
    "netlify.app", "github.io", "gitlab.io", "pages.dev", "vercel.app",
    "herokuapp.com", "blogspot.com", "wordpress.com", "onrender.com",
    "fly.dev", "web.app", "firebaseapp.com", "s3.amazonaws.com",
}


def generate_typosquats(domain: str, limit: int = 16) -> List[str]:
    dom = domain.strip().lower()
    if "." not in dom:
        return []
    parts = dom.split(".")
    # If target is a subdomain on shared PaaS (e.g. ofti.netlify.app), keep the full parent suffix (.netlify.app)
    if len(parts) >= 3 and ".".join(parts[-2:]) in SHARED_HOSTING_PARENTS:
        label = parts[-3]
        tld = ".".join(parts[-2:])
    elif len(parts) >= 2:
        label = parts[0]
        tld = ".".join(parts[1:])
    else:
        return []

    if len(label) < 3:
        return []

    candidates: set[str] = set()
    # Character omission & adjacent transposition on the same parent/TLD
    for i in range(len(label)):
        if len(label) > 3:
            cand_label = f"{label[:i]}{label[i+1:]}"
            if not cand_label.isdigit():
                candidates.add(f"{cand_label}.{tld}")
        if i + 1 < len(label) and label[i] != label[i + 1]:
            swapped = label[:i] + label[i + 1] + label[i] + label[i + 2:]
            candidates.add(f"{swapped}.{tld}")

    # Homoglyph substitutions
    for idx, ch in enumerate(label):
        if ch in HOMOGLYPH_SWAPS:
            candidates.add(f"{label[:idx]}{HOMOGLYPH_SWAPS[ch]}{label[idx+1:]}.{tld}")

    # Brand-phishing keyword combos (never check unrelated alt-TLDs like 999.com for 999.md!)
    for suffix in ("-login", "-support", "-secure", "-verify"):
        candidates.add(f"{label}{suffix}.{tld}")

    candidates.discard(dom)
    return sorted(candidates)[:limit]


class DomainTyposquatDNSCheck(BaseOSINTTool):
    name = "domain_typosquat_dns_check"
    category = "domain"
    description = "Generates same-TLD typosquat & phishing-keyword variants (respecting PaaS subdomains) and checks active DNS."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        variants = generate_typosquats(domain)
        if config.get("offline", False) or not variants:
            return ToolResult(self.name, self.category, domain, "ok", data={"typosquat_candidates": variants})

        active: Dict[str, List[str]] = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            fmap = {pool.submit(doh_resolve, v, "A", config): v for v in variants}
            for fut in as_completed(fmap):
                v = fmap[fut]
                ans = fut.result()
                ips = [str(a.get("data")) for a in ans if a.get("data")]
                if ips:
                    active[v] = ips[:3]

        phishing_kw = {
            k: v for k, v in active.items()
            if any(kw in k for kw in ("-login.", "-support.", "-secure.", "-verify."))
        }

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            data={
                "variants_checked": len(variants),
                "active_lookalike_domains": dict(sorted(active.items())),
                "active_lookalike_count": len(active),
                "active_phishing_lookalikes": dict(sorted(phishing_kw.items())),
                "active_phishing_lookalikes_count": len(phishing_kw),
            },
        )
