"""Cross-entity pivot extractor with noise filtering, link confirmation tiers, and anti-homonym scoring."""

import re
from typing import Any, Dict, List, Set, Tuple

from core.entity_extractor import is_placeholder_email

NOISE_DOMAINS: Set[str] = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "me.com", "proton.me", "protonmail.com", "pm.me", "yandex.ru", "yandex.com",
    "mail.ru", "bk.ru", "list.ru", "inbox.ru", "rambler.ru", "aol.com", "zoho.com",
    "github.com", "gitlab.com", "bitbucket.org", "users.noreply.github.com",
    "t.me", "telegram.me", "telegram.org", "tiktok.com", "instagram.com", "x.com",
    "twitter.com", "facebook.com", "fb.com", "vk.com", "youtube.com", "youtu.be",
    "linkedin.com", "reddit.com", "keybase.io", "gravatar.com", "en.gravatar.com",
    "mastodon.social", "bsky.app", "bsky.social", "linktr.ee", "medium.com", "dev.to",
    "cloudflare.com", "amazonaws.com", "googleusercontent.com", "akamai.net", "fastly.net",
    "google.com", "microsoft.com", "apple.com", "w3.org", "schema.org", "example.com",
    "duck.com", "privaterelay.appleid.com", "simplelogin.co", "addy.io",
}

NOISE_USERNAMES: Set[str] = {
    "admin", "info", "support", "contact", "hello", "sales", "noreply", "no-reply",
    "postmaster", "webmaster", "security", "abuse", "root", "user", "test", "mail",
    "share", "login", "signup", "home", "about", "privacy", "terms",
}

POPULAR_HOMONYM_HANDLES: Set[str] = {
    "alex", "ivan", "john", "mike", "max", "dima", "anna", "maria", "sergey", "peter",
    "david", "chris", "kate", "olga", "elena", "nikita", "vlad", "artem", "denis",
    "ghost", "shadow", "alpha", "omega", "panda", "wolf", "fox", "ninja", "hunter",
    "gamer", "crypto", "python", "linux", "hacker", "dev", "coder", "music", "video",
}

DIRECT_VERIFIED_MARKERS = (
    "git_commit_email", "github_commit_email_match", "dev_email_account_match",
    "dns_a_record", "tls_san", "rdns_parent", "exif_gps", "file_sha256",
    "btc_cioh_co_spender", "official_domain", "peeringdb_website",
    "crtsh_org_tls_cert", "verified_profile_link", "gravatar_account",
    "gravatar_username", "url_host", "bgp_asn",
)

HYPOTHESIS_ONLY_MARKERS = (
    "email_local_part", "cohosted_passive_dns", "candidate_usernames",
)


def _clean_domain(raw: str | None) -> str:
    if not raw:
        return ""
    d = str(raw).strip().lower().lstrip("*.")
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split(":", 1)[0].rstrip(".")
    if "." not in d or " " in d or len(d) < 4:
        return ""
    return d


def _is_non_noise_domain(domain: str) -> bool:
    if not domain or domain in NOISE_DOMAINS:
        return False
    parts = domain.split(".")
    if len(parts) >= 2 and ".".join(parts[-2:]) in NOISE_DOMAINS:
        return False
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain):
        return False
    return True


def assess_link_confirmation(
    category: str,
    target: str,
    reason: str,
    independent_anchors: int = 0,
) -> Dict[str, Any]:
    """Classify link confirmation tier & apply homonym/popularity/anchor weight penalties."""
    penalties: List[str] = []
    reason_low = reason.lower()
    is_direct = any(m in reason_low for m in DIRECT_VERIFIED_MARKERS)
    is_hypothesis_origin = any(m in reason_low for m in HYPOTHESIS_ONLY_MARKERS)

    if is_direct:
        score = 94
        level = "direct_verified"
    elif is_hypothesis_origin:
        score = 54
        level = "hypothesis_homonym_risk"
    else:
        score = 76
        level = "indirect_intersection"

    # Evaluate homonym risk for handle / social / person targets
    clean_handle = target.split(":", 1)[-1].strip().lstrip("@").lower()
    if category in ("username", "social", "person"):
        if len(clean_handle) <= 4:
            score -= 28
            penalties.append("short_handle_<=4_chars (-28%)")
        elif len(clean_handle) == 5:
            score -= 16
            penalties.append("short_handle_5_chars (-16%)")

        if clean_handle in POPULAR_HOMONYM_HANDLES:
            score -= 28
            penalties.append("popular_or_generic_handle (-28%)")

        if independent_anchors >= 2:
            score += 14
        elif not is_direct and independent_anchors == 0:
            score -= 18
            penalties.append("no_second_independent_anchor (-18%)")

    if "cohosted_passive_dns" in reason_low and independent_anchors == 0:
        score -= 20
        penalties.append("shared_ip_cohosting_without_second_anchor (-20%)")

    score = max(10, min(99, score))

    # Re-evaluate tier after penalties/anchors
    if is_direct and not penalties:
        level = "direct_verified"
    elif score >= 68 and (is_direct or independent_anchors >= 1 or not is_hypothesis_origin):
        level = "direct_verified" if is_direct else "indirect_intersection"
    else:
        level = "hypothesis_homonym_risk"

    homonym_risk = "low" if level == "direct_verified" else ("medium" if level == "indirect_intersection" else "high")
    return {
        "confirmation_level": level,
        "link_confidence_pct": score,
        "homonym_risk": homonym_risk,
        "independent_anchors": independent_anchors,
        "penalty_reasons": penalties,
    }


def _count_independent_anchors(tool_results: List[Dict[str, Any]]) -> int:
    """Count distinct non-noise anchor types discovered in tool outputs (emails, domains, wallets, bios, keys)."""
    anchor_types: Set[str] = set()
    for res in tool_results:
        if res.get("status") not in ("ok", "partial"):
            continue
        d = res.get("data") or {}
        if d.get("leaked_commit_emails") or d.get("extracted_emails") or d.get("emails"):
            anchor_types.add("email")
        if d.get("verified_domains") or d.get("san_domains") or d.get("official_domain") or d.get("blog"):
            anchor_types.add("domain")
        if d.get("crypto_addresses") or d.get("cioh_cluster_addresses"):
            anchor_types.add("crypto")
        if d.get("pgp_key_fingerprint") or d.get("ssh_public_keys") or d.get("verified_proofs"):
            anchor_types.add("crypto_proof")
        if d.get("gps_decimal") or d.get("location"):
            anchor_types.add("location")
    return len(anchor_types)


def extract_pivots_detailed(
    category: str,
    target: str,
    tool_results: List[Dict[str, Any]],
    max_pivots: int = 12,
) -> List[Dict[str, Any]]:
    """Return enriched pivot dicts with confirmation_level, link_confidence_pct & homonym_risk."""
    raw_pivots: List[Tuple[str, str, str]] = []
    seen: Set[Tuple[str, str]] = {(category, target.strip())}
    anchors = _count_independent_anchors(tool_results)

    def add(cat: str, val: str | None, reason: str) -> None:
        if not val or len(raw_pivots) >= max_pivots:
            return
        v = str(val).strip()
        if not v:
            return
        if cat == "domain":
            v = _clean_domain(v)
            if not _is_non_noise_domain(v):
                return
        elif cat == "username":
            v = v.lstrip("@")
            if len(v) < 3 or v.lower() in NOISE_USERNAMES or " " in v:
                return
        elif cat == "email":
            v = v.lower()
            if "@" not in v or is_placeholder_email(v):
                return
        elif cat == "ip":
            if not re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", v):
                return
        if (cat, v) not in seen:
            seen.add((cat, v))
            raw_pivots.append((cat, v, reason))

    for res in tool_results:
        if res.get("status") not in ("ok", "partial"):
            continue
        tname = res.get("tool_name", "tool")
        data = res.get("data") or {}

        for p in data.get("discovered_pivots", []) or []:
            if isinstance(p, dict) and p.get("category") and p.get("target"):
                add(str(p["category"]), str(p["target"]), p.get("reason", tname))

        if category == "email":
            add("username", data.get("local_part"), f"{tname}:email_local_part")
            add("domain", data.get("domain"), f"{tname}:email_domain")
            add("username", data.get("preferred_username"), f"{tname}:gravatar_username")
            for acc in data.get("linked_accounts", []) or []:
                if isinstance(acc, dict) and acc.get("username"):
                    add("username", acc["username"], f"{tname}:gravatar_account")
            for u in (data.get("github_logins") or []) + [
                m.get("username") for m in (data.get("gitlab_matches") or []) if isinstance(m, dict)
            ]:
                add("username", u, f"{tname}:dev_email_account_match")

        elif category == "ip":
            rdns = data.get("rdns_hostname")
            if rdns and "." in str(rdns):
                parts = str(rdns).rstrip(".").split(".")
                if len(parts) >= 2:
                    add("domain", ".".join(parts[-2:]), f"{tname}:rdns_parent")
            for san in (data.get("san_domains") or [])[:3]:
                add("domain", san, f"{tname}:tls_san")
            for h in (data.get("hostnames") or [])[:3]:
                add("domain", h, f"{tname}:internetdb_hostname")
            for cve in (data.get("vulns") or [])[:3]:
                add("cve", cve, f"{tname}:internetdb_cve")
            for dom in (data.get("cohosted_domains") or [])[:3]:
                add("domain", dom, f"{tname}:cohosted_passive_dns")
            for asn in (data.get("asns") or [])[:1]:
                asn_str = str(asn)
                if not asn_str.upper().startswith("AS"):
                    asn_str = f"AS{asn_str}"
                add("asn", asn_str, f"{tname}:bgp_asn")

        elif category == "domain":
            for ip in (data.get("a_records") or [])[:2]:
                add("ip", ip, f"{tname}:dns_a_record")
            for email_addr in (data.get("extracted_emails") or [])[:3]:
                add("email", email_addr, f"{tname}:public_page_email")
            for tg in (data.get("telegram_handles") or [])[:3]:
                add("social", f"telegram:{tg.lstrip('@')}", f"{tname}:page_telegram_link")
            for w in (data.get("crypto_addresses") or [])[:2]:
                add("crypto", w, f"{tname}:page_crypto_address")

        elif category == "username":
            add("domain", data.get("blog"), f"{tname}:profile_blog")
            for email_addr in (data.get("leaked_commit_emails") or [])[:3]:
                add("email", email_addr, f"{tname}:git_commit_email")
            for email_addr in (data.get("emails") or [])[:2]:
                add("email", email_addr, f"{tname}:profile_or_pgp_email")
            for tg in (data.get("telegram_handles") or [])[:2]:
                add("social", f"telegram:{tg.lstrip('@')}", f"{tname}:bio_telegram_link")
            for dom in (data.get("verified_domains") or [])[:3]:
                add("domain", dom, f"{tname}:verified_profile_link")

        elif category == "social":
            for tg in (data.get("mentioned_handles") or [])[:3]:
                add("social", f"telegram:{tg.lstrip('@')}", f"{tname}:mentioned_handle")
            for email_addr in (data.get("extracted_emails") or [])[:2]:
                add("email", email_addr, f"{tname}:bio_or_post_email")
            for dom in (data.get("external_domains") or [])[:2]:
                add("domain", dom, f"{tname}:external_bio_link")
            for w in (data.get("crypto_addresses") or [])[:2]:
                add("crypto", w, f"{tname}:post_crypto_address")

        elif category == "file":
            gps = data.get("gps_decimal")
            if gps:
                add("gps", gps, f"{tname}:exif_gps")
            sha256 = data.get("sha256")
            if sha256:
                add("hash", sha256, f"{tname}:file_sha256")
            for email_addr in (data.get("extracted_emails") or [])[:2]:
                add("email", email_addr, f"{tname}:file_strings_email")

        elif category == "company":
            add("domain", data.get("official_domain"), f"{tname}:official_domain")

        elif category == "url":
            add("domain", data.get("final_host") or data.get("host"), f"{tname}:url_host")
            for email_addr in (data.get("extracted_emails") or [])[:2]:
                add("email", email_addr, f"{tname}:page_email")

        elif category == "crypto":
            for linked in (data.get("cioh_cluster_addresses") or [])[:2]:
                add("crypto", linked, f"{tname}:btc_cioh_co_spender")

    detailed: List[Dict[str, Any]] = []
    for p_cat, p_target, p_reason in raw_pivots:
        assessment = assess_link_confirmation(p_cat, p_target, p_reason, independent_anchors=anchors)
        detailed.append({
            "category": p_cat,
            "target": p_target,
            "reason": p_reason,
            **assessment,
        })
    # Prioritize confirmed/higher-confidence pivots first
    detailed.sort(key=lambda x: x["link_confidence_pct"], reverse=True)
    return detailed


def extract_pivots_with_reasons(
    category: str,
    target: str,
    tool_results: List[Dict[str, Any]],
    max_pivots: int = 12,
) -> List[Tuple[str, str, str]]:
    """Return list of (pivot_category, pivot_target, relation_reason) extracted from tool outputs."""
    return [(d["category"], d["target"], d["reason"]) for d in extract_pivots_detailed(category, target, tool_results, max_pivots=max_pivots)]


def extract_pivots(category: str, target: str, tool_results: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    """Backwards-compatible wrapper returning (category, target) pivot tuples."""
    return [(c, t) for c, t, _ in extract_pivots_with_reasons(category, target, tool_results)]
