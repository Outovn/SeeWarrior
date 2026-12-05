"""Domain web tech stack, analytics/AdSense pub-IDs, .well-known & public OSINT entity extractor."""

import base64
import hashlib
import re
import struct
from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_json, fetch_text, get_session
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python MurmurHash3 x86 32-bit returning signed 32-bit integer (Shodan favicon hash compatible)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h1 = seed & 0xFFFFFFFF
    nblocks = len(data) // 4

    for i in range(nblocks):
        k1 = struct.unpack_from("<I", data, i * 4)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= len(data)
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


def shodan_favicon_hash(raw_icon: bytes) -> int:
    """Compute Shodan `http.favicon.hash` (mmh3 of RFC-2045 newline-wrapped base64)."""
    b64 = base64.encodebytes(raw_icon)
    return mmh3_32(b64)

TECH_SIGNATURES = {
    "WordPress": r"wp-content|wp-includes|generator\" content=\"WordPress",
    "Next.js": r"__NEXT_DATA__|_next/static",
    "React": r"react-dom|data-reactroot",
    "Vue/Nuxt": r"__NUXT__|data-v-[a-f0-9]+",
    "Shopify": r"cdn\.shopify\.com|Shopify\.theme",
    "Webflow": r"webflow\.com|data-wf-site",
    "Tilda": r"tildacdn\.com|tilda-blocks",
    "Bitrix": r"/bitrix/templates|/bitrix/js",
    "Cloudflare": r"cf-ray|cloudflare",
    "Nginx": r"nginx",
}


class DomainWebFingerprintAndLinks(BaseOSINTTool):
    name = "domain_web_fingerprint_and_links"
    category = "domain"
    description = "Extracts GA/GTM/Yandex/AdSense IDs, CMS/CDN stack, .well-known app links, emails, Telegram & crypto from public pages."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        base_url = f"https://{domain}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped", source_url=base_url)

        code, html_body, hdrs, final_url, err = fetch_text(base_url, config, timeout=9, max_bytes=250_000)
        if code == 0:
            code, html_body, hdrs, final_url, err = fetch_text(f"http://{domain}", config, timeout=8, max_bytes=250_000)

        if code == 0 and not html_body:
            return ToolResult(self.name, self.category, domain, "no_data", source_url=base_url, error=err)

        title_m = re.search(r"<title[^>]*>(.*?)</title>", html_body, re.I | re.S)
        page_title = sanitize_external_text(re.sub(r"<[^>]+>", "", title_m.group(1)), 160) if title_m else None

        blob = html_body + "\n" + " ".join(f"{k}:{v}" for k, v in hdrs.items())
        tech_stack = [name for name, pat in TECH_SIGNATURES.items() if re.search(pat, blob, re.I)]
        if hdrs.get("server"):
            tech_stack.append(f"Server:{sanitize_external_text(hdrs['server'], 50)}")

        # Analytics & AdSense IDs (critical for cross-domain ownership correlation)
        ga_ids = sorted(set(re.findall(r"\b(?:G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{4,10})\b", html_body)))
        ym_ids = sorted(set(re.findall(r"ym\(\s*(\d{5,12})\s*,|mc\.yandex\.ru/watch/(\d{5,12})", html_body)))
        ym_flat = sorted({x for pair in ym_ids for x in pair if x})
        fb_pixels = sorted(set(re.findall(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]", html_body)))

        # ads.txt publisher IDs
        ads_pubs: List[str] = []
        c_ads, ads_txt, _, _, _ = fetch_text(f"{base_url}/ads.txt", config, timeout=5, max_bytes=50_000)
        if c_ads == 200 and ads_txt:
            ads_pubs = sorted(set(re.findall(r"pub-\d{12,18}", ads_txt)))[:10]

        # .well-known mobile app ownership proofs (assetlinks.json / apple-app-site-association)
        android_packages: List[str] = []
        c_al, al_json, _ = fetch_json(f"{base_url}/.well-known/assetlinks.json", config, timeout=5)
        if c_al == 200 and isinstance(al_json, list):
            for entry in al_json[:10]:
                pkg = ((entry.get("target") or {}).get("package_name")) if isinstance(entry, dict) else None
                if pkg:
                    android_packages.append(sanitize_external_text(pkg, 100))

        ents = extract_entities(html_body)
        analytics_all = ga_ids + [f"YM-{y}" for y in ym_flat] + [f"FBP-{p}" for p in fb_pixels] + ads_pubs

        # Photon-style lightweight public endpoint, JS & form discovery
        script_srcs = sorted(set(re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html_body, re.I)))[:15]
        form_actions = sorted(set(re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', html_body, re.I)))[:10]
        api_paths = sorted(set(re.findall(r'["\'](/(?:api|v\d+|graphql|wp-json|auth|oauth)[^"\'\s<>]{1,80})["\']', html_body, re.I)))[:15]

        # Shodan Favicon MurmurHash3 fingerprint (finds origin servers behind CDNs & co-owned sites)
        favicon_mmh3 = None
        favicon_sha256 = None
        sess = get_session(config.get("user_agent"))
        if sess is not None:
            icon_m = re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]+href=["\']([^"\']+)["\']', html_body, re.I)
            icon_url = f"{base_url}/favicon.ico"
            if icon_m:
                href = icon_m.group(1).strip()
                if href.startswith("http"):
                    icon_url = href
                elif href.startswith("//"):
                    icon_url = f"https:{href}"
                elif href.startswith("/"):
                    icon_url = f"{base_url}{href}"
            try:
                f_resp = sess.get(icon_url, timeout=5)
                if f_resp.status_code == 200 and 16 <= len(f_resp.content) <= 500_000:
                    favicon_mmh3 = shodan_favicon_hash(f_resp.content)
                    favicon_sha256 = hashlib.sha256(f_resp.content).hexdigest()
            except Exception:
                pass

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            source_url=final_url,
            data={
                "http_status": code,
                "final_url": final_url,
                "page_title": page_title,
                "tech_stack": sorted(set(tech_stack)),
                "analytics_ids": analytics_all,
                "ads_txt_publishers": ads_pubs,
                "favicon_shodan_mmh3": favicon_mmh3,
                "favicon_shodan_pivot": f"https://www.shodan.io/search?query=http.favicon.hash:{favicon_mmh3}" if favicon_mmh3 is not None else None,
                "favicon_sha256": favicon_sha256,
                "android_assetlinks_packages": android_packages,
                "discovered_scripts": [sanitize_external_text(s, 140) for s in script_srcs],
                "discovered_forms": [sanitize_external_text(f, 120) for f in form_actions],
                "discovered_api_paths": [sanitize_external_text(a, 100) for a in api_paths],
                "extracted_emails": ents["emails"][:10],
                "telegram_handles": ents["telegram_links"][:10],
                "crypto_addresses": (ents["btc_addresses"] + ents["eth_addresses"] + ents["tron_addresses"] + ents["ton_addresses"])[:8],
            },
        )
