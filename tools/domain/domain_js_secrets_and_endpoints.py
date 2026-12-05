"""Public JS bundle OSINT scanner: cloud buckets, backend API/WSS hosts, source maps, emails & TG bots."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from typing import Any, Dict, List, Set
import urllib.parse

from core.entity_extractor import extract_entities
from core.http_client import fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

VENDOR_SKIP_RE = re.compile(
    r"(?:googletagmanager|google-analytics|mc\.yandex|connect\.facebook|cloudflareinsights|"
    r"cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|ajax\.googleapis|jquery|bootstrap|sentry|"
    r"hotjar|intercom|crisp\.chat|recaptcha|hcaptcha|turnstile)",
    re.I,
)

BUCKET_PATTERNS = [
    r"https?://[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:/[a-zA-Z0-9._-]+)?",
    r"https?://s3\.amazonaws\.com/[a-zA-Z0-9._-]+",
    r"https?://storage\.googleapis\.com/[a-zA-Z0-9._-]+",
    r"https?://[a-z0-9-]+\.blob\.core\.windows\.net(?:/[a-zA-Z0-9._-]+)?",
    r"https?://[a-z0-9-]+\.r2\.dev",
    r"https?://[a-z0-9-]+\.firebaseio\.com",
    r"https?://[a-z0-9-]+\.supabase\.co",
]


def parse_js_bundle_artifacts(js_text: str) -> Dict[str, Any]:
    """Extract cloud buckets, backend API/WSS URLs, source maps, emails, and Telegram handles from JS."""
    if not js_text:
        return {}

    buckets: Set[str] = set()
    for pat in BUCKET_PATTERNS:
        for m in re.findall(pat, js_text, re.I):
            buckets.add(sanitize_external_text(m, 160))

    api_hosts: Set[str] = set()
    for m in re.findall(
        r"(?:https?|wss?)://(?:api|graphql|ws|auth|sso|backend|gateway|internal|admin)[a-z0-9.-]*\.[a-z]{2,12}(?::\d+)?[^\s\"'`<>\\]{0,70}",
        js_text,
        re.I,
    ):
        api_hosts.add(sanitize_external_text(m, 160))

    wss_urls = sorted({sanitize_external_text(u, 150) for u in re.findall(r"wss?://[^\s\"'`<>\\]{4,140}", js_text, re.I)})
    rel_apis = sorted({
        sanitize_external_text(p, 100)
        for p in re.findall(r"[\"'](/(?:api|graphql|v[1-4]|oauth|auth)/[a-zA-Z0-9_./-]{2,80})[\"']", js_text)
    })
    source_maps = sorted({
        sanitize_external_text(sm, 150)
        for sm in re.findall(r"//[#@]\s*sourceMappingURL=([^\s\"'<>]+)", js_text)
    })

    ents = extract_entities(js_text)
    tg_bots = sorted({
        m.lstrip("@")
        for m in re.findall(r"@[A-Za-z0-9_]{4,30}bot\b", js_text, re.I)
    } | set(ents["telegram_links"]))

    return {
        "cloud_storage_buckets": sorted(buckets)[:15],
        "backend_api_urls": sorted(api_hosts)[:20],
        "websocket_endpoints": wss_urls[:10],
        "relative_api_routes": rel_apis[:20],
        "source_maps_exposed": source_maps[:8],
        "extracted_emails": ents["emails"][:10],
        "telegram_handles": tg_bots[:10],
    }


class DomainJSBundleOSINT(BaseOSINTTool):
    name = "domain_js_bundle_osint"
    category = "domain"
    description = "Fetches first-party JS bundles from homepage and extracts cloud buckets, API/WSS hosts, source maps & emails."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        base_url = f"https://{domain}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped", source_url=base_url)

        code, html_body, _, final_url, err = fetch_text(base_url, config, timeout=8, max_bytes=250_000)
        if code == 0 or not html_body:
            return ToolResult(self.name, self.category, domain, "no_data", source_url=base_url, error=err)

        raw_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html_body, re.I)
        candidate_js: List[str] = []
        seen_u: Set[str] = set()
        for src in raw_srcs:
            abs_u = urllib.parse.urljoin(final_url, src.strip())
            if not abs_u.startswith(("http://", "https://")) or VENDOR_SKIP_RE.search(abs_u):
                continue
            host = (urllib.parse.urlparse(abs_u).hostname or "").lower()
            if domain in host or abs_u.endswith(".js") or "/static/" in abs_u or "/assets/" in abs_u:
                if abs_u not in seen_u:
                    seen_u.add(abs_u)
                    candidate_js.append(abs_u)
            if len(candidate_js) >= 5:
                break

        if not candidate_js:
            return ToolResult(self.name, self.category, domain, "no_data", source_url=final_url)

        combined_js: List[str] = []
        fetched_urls: List[str] = []
        with ThreadPoolExecutor(max_workers=5) as pool:
            fmap = {
                pool.submit(fetch_text, u, config, timeout=6, max_bytes=300_000): u
                for u in candidate_js
            }
            for fut in as_completed(fmap):
                u = fmap[fut]
                sc, body, _, _, _ = fut.result()
                if sc == 200 and body:
                    fetched_urls.append(u)
                    combined_js.append(body)

        if not combined_js:
            return ToolResult(self.name, self.category, domain, "no_data", source_url=final_url)

        parsed = parse_js_bundle_artifacts("\n".join(combined_js))
        has_findings = any(bool(v) for v in parsed.values())
        if not has_findings:
            return ToolResult(self.name, self.category, domain, "no_data", source_url=final_url)

        parsed["js_bundles_analyzed"] = fetched_urls
        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            source_url=final_url,
            data=parsed,
        )
