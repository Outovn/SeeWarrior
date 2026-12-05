"""Multi-entity OSINT artifact scraper with escape decoding, placeholder filtering & crypto checksum validation."""

import html
import re
from typing import Dict, List

from tools.crypto.address_classifier import decode_ton_address, verify_base58check, verify_bech32

COMMON_FILE_EXT_TLDS = {
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "mjs",
    "json", "xml", "html", "htm", "php", "asp", "aspx", "jsp", "pdf", "zip",
    "tar", "gz", "mp4", "mp3", "wav", "woff", "woff2", "ttf", "eot", "py",
    "txt", "md", "yml", "yaml", "toml", "ini", "log",
}

PLACEHOLDER_EMAIL_LOCALS = {
    "example", "user", "test", "demo", "sample", "name", "email", "your",
    "you", "someone", "nobody", "noreply", "no-reply", "donotreply", "placeholder",
}

PLACEHOLDER_EMAIL_DOMAINS = {
    "example.com", "example.org", "example.net", "domain.com", "test.com",
    "yourdomain.com", "company.com", "email.com", "sentry.io", "wixpress.com",
}


def is_placeholder_email(email: str) -> bool:
    e = email.strip().lower()
    if "@" not in e:
        return True
    local, dom = e.split("@", 1)
    if local in PLACEHOLDER_EMAIL_LOCALS or dom in PLACEHOLDER_EMAIL_DOMAINS:
        return True
    if dom.endswith((".example", ".invalid", ".localhost", ".test")):
        return True
    return False


def _unescape_web_text(text: str) -> str:
    """Decode HTML entities and JSON unicode escapes (\\u003e -> '>') before regex extraction."""
    cleaned = html.unescape(text)
    cleaned = re.sub(
        r"\\u00([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)),
        cleaned,
    )
    cleaned = re.sub(
        r"\\x([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)),
        cleaned,
    )
    return cleaned


def extract_entities(text: str) -> Dict[str, List[str]]:
    """Extract validated emails, IPs, domains, URLs, handles, phones, crypto addresses, hashes, CVEs, ASNs."""
    if not text:
        return {
            "emails": [], "ips": [], "urls": [], "domains": [], "handles": [],
            "telegram_links": [], "phones": [], "btc_addresses": [], "eth_addresses": [],
            "tron_addresses": [], "ton_addresses": [], "cves": [], "asns": [],
            "hashes": [], "analytics_ids": [],
        }

    norm = _unescape_web_text(text)

    raw_emails = re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b", norm)
    emails = sorted({
        re.sub(r"^u003[a-f0-9]", "", e, flags=re.I).lower()
        for e in raw_emails
        if not is_placeholder_email(re.sub(r"^u003[a-f0-9]", "", e, flags=re.I))
    })

    raw_ips = re.findall(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b", norm)
    ips = sorted(set(raw_ips))
    urls = sorted(set(re.findall(r"https?://[^\s<>\"'\)\]]+", norm)))

    raw_domains = re.findall(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,12}\b", norm)
    domains = sorted({
        d.lower() for d in raw_domains
        if d.rsplit(".", 1)[-1].lower() not in COMMON_FILE_EXT_TLDS
        and not re.match(r"^\d+\.\d+$", d)
    })

    email_domains = {e.split("@", 1)[1].lower() for e in emails}
    handles = sorted({
        h for h in re.findall(r"(?<![A-Za-z0-9._%+-])@[A-Za-z0-9_][A-Za-z0-9_.]{2,31}\b", norm)
        if h.lstrip("@").lower() not in email_domains
    })
    telegram_links = sorted({
        m for m in re.findall(r"(?:https?://)?(?:t\.me|telegram\.me)/([A-Za-z0-9_]{4,32})", norm, flags=re.IGNORECASE)
        if m.lower() not in {"share", "joinchat", "s", "addstickers", "proxy"}
    })
    phones = sorted(set(re.findall(r"\+\d[\d\s\-()]{7,16}\d", norm)))

    # Validate crypto addresses cryptographically so hex hashes (e.g. 32-char MD5 starting with '3') never false-trigger!
    btc_candidates = re.findall(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b", norm)
    btc = sorted({
        a for a in btc_candidates
        if not re.match(r"^[a-fA-F0-9]+$", a)
        and (verify_bech32(a) is not None if a.lower().startswith("bc1") else verify_base58check(a))
    })

    eth = sorted(set(re.findall(r"\b0x[a-fA-F0-9]{40}\b", norm)))

    tron_candidates = re.findall(r"\bT[A-Za-z1-9]{33}\b", norm)
    tron = sorted({
        a for a in tron_candidates
        if not re.match(r"^[A-Fa-f0-9]+$", a) and verify_base58check(a)
    })

    ton_candidates = re.findall(r"\b(?:EQ|UQ)[A-Za-z0-9_-]{46}\b", norm)
    ton = sorted({
        a for a in ton_candidates
        if decode_ton_address(a).get("checksum_valid")
    })

    cves = sorted({c.upper() for c in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", norm, flags=re.IGNORECASE)})
    asns = sorted({a.upper() for a in re.findall(r"\bAS\d{1,7}\b", norm, flags=re.IGNORECASE)})
    hashes = sorted(set(re.findall(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b", norm)))
    analytics_ids = sorted(set(re.findall(r"\b(?:G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{4,10}|pub-\d{12,18})\b", norm)))

    return {
        "emails": emails,
        "ips": ips,
        "urls": urls,
        "domains": domains,
        "handles": handles,
        "telegram_links": telegram_links,
        "phones": phones,
        "btc_addresses": btc,
        "eth_addresses": eth,
        "tron_addresses": tron,
        "ton_addresses": ton,
        "cves": cves,
        "asns": asns,
        "hashes": hashes,
        "analytics_ids": analytics_ids,
    }
