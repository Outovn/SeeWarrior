"""Deterministic & evidence-aware validity probability (0-100%) and technical status classifier."""

from typing import Any, Dict, Tuple

TECH_STATUS_RU: Dict[str, str] = {
    "found": "найдено",
    "not_found": "не найдено",
    "antibot": "антибот",
    "timeout": "таймаут",
    "source_error": "ошибка источника",
    "skipped": "пропущено",
}


def classify_tech_status(status: str, error: str, data: Dict[str, Any] | None = None) -> str:
    """Classify tool execution outcome into found / not_found / antibot / timeout / source_error / skipped."""
    err_low = (error or "").lower()
    if "antibot" in err_low or "captcha" in err_low or "429" in err_low or "cloudflare" in err_low:
        return "antibot"
    if "timeout" in err_low or "timed out" in err_low:
        return "timeout"
    if status == "skipped":
        return "skipped"
    if status == "error" or err_low.startswith("source_error"):
        return "source_error"
    if status in ("ok", "partial"):
        has_values = any(v not in (None, "", [], {}) for v in (data or {}).values())
        return "found" if has_values else "not_found"
    if status == "no_data":
        if "http_5" in err_low or "connection" in err_low:
            return "source_error"
        return "not_found"
    return "source_error"

TOOL_BASE_CONFIDENCE: Dict[str, int] = {
    # IP tools
    "ip_classification_rdns": 98,
    "ip_rdap_lookup": 96,
    "ip_asn_bgp_lookup": 95,
    "ip_tls_certificate": 95,
    "ip_geolocation_isp": 82,
    "ip_reputation_pivots": 88,
    "ip_tor_onionoo_check": 96,
    "ip_cidr_subnet_info": 92,
    "ip_internetdb_ports_cves": 95,
    "ip_threat_proxy_intel": 88,
    "ip_cohosted_domains": 84,
    "ip_bgp_peers_rpki_history": 95,
    "ip_isc_sans_and_blocklists": 90,
    "ip_threatfox_sslbl_urlhaus": 93,
    "ip_bgp_history_ixp_whois": 95,
    # Domain tools
    "domain_doh_dns": 97,
    "domain_rdap_lookup": 96,
    "domain_crtsh_subdomains": 93,
    "domain_wayback_history": 90,
    "domain_security_robots": 92,
    "domain_sitemap_feed_check": 92,
    "domain_public_dork_audit": 60,
    "domain_caa_bimi_check": 96,
    "domain_spf_dmarc_analyzer": 96,
    "domain_http_headers": 91,
    "domain_deep_infra_fingerprint": 96,
    "domain_web_fingerprint_and_links": 91,
    "domain_passive_intel": 87,
    "domain_dnssec_dane_mta_sts": 96,
    "domain_feeds_and_archive_age": 90,
    "domain_typosquat_dns_check": 92,
    "domain_openphish_threatfox_anubis": 91,
    "domain_grep_hudson_code_search": 89,
    "domain_js_bundle_osint": 92,
    # Phone / Number tools
    "phone_e164_analyzer": 95,
    "phone_timezone_window": 90,
    "phone_prefix_risk_detector": 84,
    "phone_footprint_dorks": 82,
    "phone_deep_intelligence": 90,
    # Email tools
    "email_syntax_and_pivots": 92,
    "email_gravatar_lookup": 89,
    "email_mx_spf_check": 95,
    "email_dork_pivots": 85,
    "email_public_account_probe": 91,
    "email_domain_risk_and_provider": 94,
    "email_npm_gitlab_commits_hunt": 94,
    "email_stealer_stats_and_code": 88,
    # Username tools
    "github_deep_osint": 93,
    "github_commit_email_forensics": 96,
    "dev_registry_lookup": 87,
    "pgp_keyserver_lookup": 94,
    "public_username_checker": 85,
    "username_dork_variants": 84,
    "username_extended_pivots": 85,
    "username_activity_fingerprint": 83,
    "username_mutation_generator": 86,
    "username_ecosystem_deep_footprint": 92,
    "username_gists_and_archive_org": 90,
    "username_maigret_tagged_platforms": 85,
    "username_link_aggregator_scraper": 91,
    "username_avatar_and_ssh_keys": 95,
    # Social tools
    "social_platform_pivots": 86,
    "telegram_public_preview": 91,
    "social_public_profile_intel": 88,
    # Person tools
    "person_name_intel": 86,
    # Crypto tools
    "crypto_address_classifier": 96,
    "crypto_tx_flow_analyzer": 96,
    "crypto_explorer_pivots": 88,
    "crypto_balance_tokens_and_tags": 95,
    "crypto_forensic_heuristics": 89,
    "crypto_multichain_evm_l2_and_sol": 93,
    # File / Image tools
    "image_exif_local": 97,
    "file_deep_forensics": 96,
    "file_entropy_and_carving_audit": 96,
    # URL / Hash / GPS / Company / Infrastructure tools
    "url_structure_inspector": 95,
    "url_redirect_and_threat_intel": 91,
    "url_openphish_threatfox_sslbl": 92,
    "hash_identifier": 94,
    "hash_live_intel": 95,
    "gps_coords_reverse_geo": 95,
    "gps_geoint_analyzer": 94,
    "company_gleif_lei": 95,
    "company_registry_and_wiki": 91,
    "company_sec_edgar_and_crtsh": 92,
    "company_aleph_icij_uk_patents": 89,
    "cve_nvd_lookup": 97,
    "cve_cisa_kev_epss_poc": 96,
    "asn_ripe_lookup": 96,
    "asn_prefixes_neighbours_peeringdb": 95,
    "vessel_mmsi_flag": 88,
    "flight_opensky_adsb": 92,
    "vin_nhtsa_decoder": 97,
    "bin_iin_prefix_lookup": 90,
    "mac_oui_lookup": 95,
}


def score_tool_result(
    tool_name: str,
    status: str,
    data: Dict[str, Any],
    target: str = "",
) -> Dict[str, int]:
    """Compute evidence-based per-field confidence % based on match quality, sample size, and source authority."""
    if status not in ("ok", "partial") or not data:
        return {k: 0 for k in (data or {})}

    base = TOOL_BASE_CONFIDENCE.get(tool_name, 75)
    if status == "partial":
        base = max(45, base - 12)
    scores: Dict[str, int] = {}

    clean_target = target.strip().lstrip("@").lower()
    is_short_or_common_handle = bool(
        clean_target
        and (
            len(clean_target) <= 4
            or clean_target in {"alex", "ivan", "john", "mike", "max", "dima", "anna", "admin", "user", "test", "dev"}
        )
    )

    for key, val in data.items():
        if val is None or val == "" or val == [] or val == {}:
            scores[key] = 0
            continue
        pct = base

        # 1. Search dorks, pivot URLs & unverified leads are research pointers, not confirmed facts
        if "dork" in key or "pivot" in key or "search_url" in key or key in ("candidate_urls", "typosquat_candidates"):
            pct = min(pct, 55)

        # 2. Crypto checksum validation drives certainty
        elif tool_name == "crypto_address_classifier":
            cs = data.get("checksum_valid")
            if cs is True:
                pct = 98
            elif cs is False:
                pct = 20
            else:
                pct = 76

        # 3. Username enumeration: scale with API vs HTML verification + homonym risk
        elif tool_name in ("public_username_checker", "username_maigret_tagged_platforms", "username_extended_pivots"):
            vmethods = data.get("verification_methods") or {}
            if key == "found_profiles" and isinstance(val, dict):
                api_cnt = sum(1 for p in val if vmethods.get(p) == "api_verified")
                if vmethods and api_cnt == len(val):
                    pct = 91
                elif vmethods and api_cnt > 0:
                    pct = 84
                else:
                    pct = 78
                if is_short_or_common_handle:
                    pct -= 15

        # 4. Behavioral timezone inference scales with sample size
        elif key in ("inferred_utc_offset", "sleep_window_utc", "peak_utc_hours"):
            n_samples = int(data.get("events_sampled") or data.get("timestamps_sampled") or 0)
            if n_samples >= 25:
                pct = 84
            elif n_samples >= 10:
                pct = 72
            else:
                pct = 56

        # 5. Phone / GeoIP estimates vs authoritative attributes
        elif tool_name == "phone_e164_analyzer":
            if key == "country_guess":
                pct = 65
            elif key == "carrier":
                pct = 82
            elif key == "valid" and val is False:
                pct = 95
        elif tool_name == "phone_prefix_risk_detector" and key in ("original_carrier_prefix_hint", "line_type_estimate"):
            pct = 72  # MNP number portability caveat
        elif tool_name == "ip_classification_rdns" and key == "rdns_hostname":
            pct = 96 if data.get("fcrdns_verified") else 84
        elif tool_name == "ip_geolocation_isp" and key in ("city", "regionName", "gps_approx"):
            pct = 62
        elif tool_name == "ip_threat_proxy_intel" and key in ("otx_pulses", "threat_matches"):
            pct = 58 if data.get("is_cloud_hosting") else 86
        elif key in (
            "leaked_commit_emails", "sha256", "md5", "gps_decimal", "san_domains", "verified_links",
            "sha256_fingerprint", "ssh_key_reused_across_forges", "identical_avatar_clusters", "source_maps_exposed",
        ):
            pct = max(pct, 97)
        elif key in ("heuristic_flags", "cioh_cluster_addresses"):
            pct = min(pct, 82)

        scores[key] = max(0, min(100, pct))

    return scores
