"""Cross-tool intelligence synthesis, link confirmation tiers, homonym separation & knowledge graph."""

from collections import Counter, defaultdict
from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Set, Tuple

from core.correlator import assess_link_confirmation

CONFIRMATION_LABELS_RU: Dict[str, str] = {
    "direct_verified": "прямое подтверждение (верифицированный источник)",
    "indirect_intersection": "косвенное пересечение (2+ сигнала)",
    "hypothesis_homonym_risk": "гипотеза / риск тёзки-омонима (проверить глазами)",
}


def _node_id(cat: str, val: str) -> str:
    return f"{cat}:{val}"


def synthesize_intelligence(report: Dict[str, Any]) -> Dict[str, Any]:
    """Synthesize knowledge graph, tech status counts, confirmed connections & homonym hypotheses."""
    return synthesize_unified_intelligence([report])


def synthesize_unified_intelligence(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build a unified knowledge graph & synthesis across one or many target reports."""
    nodes: Dict[str, Dict[str, Any]] = {}
    edges: List[Dict[str, Any]] = []
    seen_edges: Set[Tuple[str, str, str]] = set()

    def add_node(cat: str, val: str, label: str = "", confidence: int = 85, confirmation_level: str = "direct_verified") -> str:
        nid = _node_id(cat, val)
        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "category": cat,
                "value": val,
                "label": label or val,
                "confidence": confidence,
                "confirmation_level": confirmation_level,
            }
        else:
            nodes[nid]["confidence"] = max(nodes[nid]["confidence"], confidence)
            rank = {"hypothesis_homonym_risk": 0, "indirect_intersection": 1, "direct_verified": 2}
            if rank.get(confirmation_level, 0) > rank.get(nodes[nid].get("confirmation_level", "hypothesis_homonym_risk"), 0):
                nodes[nid]["confirmation_level"] = confirmation_level
        return nid

    def add_edge(src: str, dst: str, rel: str, meta: Dict[str, Any] | None = None) -> None:
        key = (src, dst, rel)
        if src != dst and key not in seen_edges:
            seen_edges.add(key)
            edge_obj: Dict[str, Any] = {"source": src, "target": dst, "relation": rel}
            if meta:
                edge_obj.update(meta)
            edges.append(edge_obj)

    signal_sources: Dict[str, List[str]] = defaultdict(list)
    high_value_findings: List[Dict[str, Any]] = []
    risk_indicators: List[str] = []
    next_recommendations: List[str] = []
    tech_status_counts: Counter[str] = Counter()
    confirmed_connections: List[Dict[str, Any]] = []
    possible_homonym_hypotheses: List[Dict[str, Any]] = []
    seen_conn_keys: Set[Tuple[str, str, str]] = set()
    timeline_events: List[Dict[str, str]] = []
    seen_timeline: Set[Tuple[str, str, str]] = set()
    entity_root_touches: Dict[str, Set[str]] = defaultdict(set)
    ioc_sets: Dict[str, Set[str]] = defaultdict(set)
    current_root_id = ""

    def _norm_ts(raw_ts: Any) -> str:
        s = str(raw_ts or "").strip()
        if not s:
            return ""
        # Wayback YYYYMMDDHHMMSS -> ISO
        if re.match(r"^\d{14}$", s):
            return f"{s[:4]}-{s[4:6]}-{s[6:8]}T{s[8:10]}:{s[10:12]}:{s[12:14]}Z"
        # EXIF YYYY:MM:DD HH:MM:SS -> ISO
        if re.match(r"^\d{4}:\d{2}:\d{2}\s+\d{2}:\d{2}:\d{2}", s):
            return s[:10].replace(":", "-") + "T" + s[11:19] + "Z"
        if re.match(r"^\d{4}-\d{2}-\d{2}", s):
            return s[:25]
        return ""

    def _add_timeline(ts_raw: Any, label: str, entity: str, source: str) -> None:
        iso = _norm_ts(ts_raw)
        if not iso:
            return
        k = (iso[:19], label, entity)
        if k not in seen_timeline:
            seen_timeline.add(k)
            timeline_events.append({
                "timestamp": iso,
                "event": label,
                "entity": entity,
                "source": source,
            })

    def record_connection(src_label: str, dst_label: str, rel: str, meta: Dict[str, Any]) -> None:
        k = (src_label, dst_label, rel)
        if k in seen_conn_keys:
            return
        seen_conn_keys.add(k)
        item = {
            "from": src_label,
            "to": dst_label,
            "relation": rel,
            "confirmation_level": meta.get("confirmation_level", "indirect_intersection"),
            "confirmation_label_ru": CONFIRMATION_LABELS_RU.get(meta.get("confirmation_level", "indirect_intersection"), ""),
            "link_confidence_pct": meta.get("link_confidence_pct", 75),
            "homonym_risk": meta.get("homonym_risk", "low"),
            "penalty_reasons": meta.get("penalty_reasons", []),
        }
        if item["confirmation_level"] == "hypothesis_homonym_risk":
            possible_homonym_hypotheses.append(item)
        else:
            confirmed_connections.append(item)

    def process_subreport(sub: Dict[str, Any], parent_id: str | None) -> None:
        cat = sub.get("category", "")
        targ = sub.get("target", "")
        link_meta = sub.get("link_assessment") or {
            "confirmation_level": "direct_verified",
            "link_confidence_pct": 100 if parent_id is None else 85,
            "homonym_risk": "low",
            "penalty_reasons": [],
        }
        cur_id = add_node(
            cat,
            targ,
            f"{cat}:{targ}",
            confidence=int(link_meta.get("link_confidence_pct", 90)),
            confirmation_level=str(link_meta.get("confirmation_level", "direct_verified")),
        )
        if current_root_id:
            entity_root_touches[cur_id].add(current_root_id)
        if cat in ("ip", "domain", "email", "crypto", "cve", "asn", "hash", "url") and targ:
            ioc_sets[cat].add(targ)
        elif cat == "social" and targ:
            ioc_sets["handles"].add(targ)
        elif cat == "username" and targ:
            ioc_sets["handles"].add(targ)

        if parent_id and cur_id != parent_id:
            rel = sub.get("pivot_reason", "pivoted_to")
            add_edge(parent_id, cur_id, rel, link_meta)
            record_connection(parent_id, cur_id, rel, link_meta)

        for tr in sub.get("tool_results", []):
            status = tr.get("status", "")
            t_status = tr.get("tech_status") or ("found" if status in ("ok", "partial") else ("skipped" if status == "skipped" else "not_found"))
            tech_status_counts[t_status] += 1

            tname = tr.get("tool_name", "")
            data = tr.get("data") or {}
            conf = tr.get("confidence_pct") or {}
            if status not in ("ok", "partial"):
                continue

            if data.get("is_tor_exit") or data.get("is_tor_relay"):
                risk_indicators.append(f"Tor node detected on {targ} ({tname})")
            if data.get("is_proxy_or_vpn"):
                risk_indicators.append(f"VPN/Proxy indicator on {targ} ({tname})")
            if data.get("is_disposable_domain"):
                risk_indicators.append(f"Disposable/privacy-relay email domain on {targ}")
            if data.get("vulns"):
                risk_indicators.append(f"Known CVEs exposed on {targ}: {', '.join(data['vulns'][:5])}")
            if data.get("urlhaus_status") == "listed" or data.get("threat_matches"):
                risk_indicators.append(f"Threat-intel match on {targ} ({tname})")
            if data.get("scam_flag") or data.get("is_scam"):
                risk_indicators.append(f"Scam/Abuse flag reported for {targ} ({tname})")
            if data.get("in_cisa_kev"):
                risk_indicators.append(f"CISA KEV actively exploited vulnerability: {targ}")
            if data.get("rpki_roa_status") == "invalid":
                risk_indicators.append(f"Invalid RPKI ROA on {targ} (potential BGP hijack/misconfig)")
            if data.get("bgp_multi_origin_180d"):
                risk_indicators.append(f"Multiple BGP origin ASNs seen in 180d for {targ}")
            if data.get("source_maps_exposed"):
                risk_indicators.append(f"Public JS source maps (.js.map) exposed on {targ}")
            if data.get("active_phishing_lookalikes_count", 0) > 0:
                risk_indicators.append(f"{data['active_phishing_lookalikes_count']} active phishing-keyword lookalike domains resolving for {targ}")
            if data.get("risk_flags"):
                for rf in data["risk_flags"]:
                    risk_indicators.append(f"{targ}: {rf} ({tname})")

            for field_name in (
                "name", "display_name", "legal_name", "country", "location",
                "org", "isp", "asn", "inferred_utc_offset", "registrar",
            ):
                val = data.get(field_name)
                if isinstance(val, str) and val.strip():
                    signal_sources[f"{field_name}={val.strip()}"].append(tname)

            # Mine chronological timeline events & IOCs
            for ts_key, ts_label in (
                ("created_at", "account_created"),
                ("published", "cve_published"),
                ("last_modified", "cve_modified"),
                ("not_before", "tls_cert_issued"),
                ("not_after", "tls_cert_expires"),
                ("wayback_first_capture", "wayback_first_archive"),
                ("wayback_last_capture", "wayback_last_archive"),
                ("first_seen_utc", "wallet_first_tx"),
                ("last_seen_utc", "wallet_last_tx"),
            ):
                if data.get(ts_key):
                    _add_timeline(data[ts_key], ts_label, f"{cat}:{targ}", tname)

            ev_map = data.get("events")
            if isinstance(ev_map, dict):
                for ek, ev in ev_map.items():
                    _add_timeline(ev, f"rdap_{ek}", f"{cat}:{targ}", tname)

            exif_tags = data.get("exif_tags")
            if isinstance(exif_tags, dict) and exif_tags.get("DateTimeOriginal"):
                _add_timeline(exif_tags["DateTimeOriginal"], "photo_exif_captured", f"{cat}:{targ}", tname)

            for aid in (data.get("analytics_ids") or []):
                ioc_sets["analytics_ids"].add(str(aid))
            for ip_a in (data.get("a_records") or []):
                ioc_sets["ip"].add(str(ip_a))
            if data.get("sha256"):
                ioc_sets["hash"].add(str(data["sha256"]))

            for interesting_key in (
                "leaked_commit_emails", "found_profiles", "verified_links", "san_domains",
                "subdomains", "open_ports", "vulns", "analytics_ids", "ads_txt_publishers",
                "verification_providers", "spf_vendors", "gps_decimal", "inferred_utc_offset",
                "sleep_window_utc", "cioh_cluster_addresses", "tokens", "ens_name", "ton_dns",
                "malware_family", "interpol_matches", "opensanctions_matches", "orcid_matches",
                "cloud_storage_buckets", "ssh_key_reused_across_forges", "identical_avatar_clusters", "peeringdb_ixp_pops",
            ):
                val = data.get(interesting_key)
                if val:
                    high_value_findings.append({
                        "entity": f"{cat}:{targ}",
                        "tool": tname,
                        "key": interesting_key,
                        "value": val,
                        "confidence_pct": conf.get(interesting_key, 80),
                    })

            # Graph links from tool outputs with explicit confirmation assessment
            for email_addr in (data.get("leaked_commit_emails") or []) + (data.get("extracted_emails") or []) + (data.get("emails") or []):
                if isinstance(email_addr, str) and "@" in email_addr:
                    ioc_sets["email"].add(email_addr)
                    rel_name = f"{tname}:git_commit_email" if email_addr in (data.get("leaked_commit_emails") or []) else f"{tname}:email"
                    m_assess = assess_link_confirmation("email", email_addr, rel_name, independent_anchors=1)
                    nid = add_node("email", email_addr, email_addr, conf.get("leaked_commit_emails", m_assess["link_confidence_pct"]), m_assess["confirmation_level"])
                    if current_root_id:
                        entity_root_touches[nid].add(current_root_id)
                    add_edge(cur_id, nid, rel_name, m_assess)
                    record_connection(cur_id, nid, rel_name, m_assess)

            for dom in (data.get("san_domains") or [])[:5] + (data.get("verified_domains") or [])[:5] + (data.get("external_domains") or [])[:5]:
                if isinstance(dom, str) and "." in dom:
                    clean_d = dom.lstrip("*.")
                    ioc_sets["domain"].add(clean_d)
                    rel_name = f"{tname}:tls_san" if dom in (data.get("san_domains") or []) else f"{tname}:domain"
                    m_assess = assess_link_confirmation("domain", clean_d, rel_name, independent_anchors=1)
                    nid = add_node("domain", clean_d, clean_d, m_assess["link_confidence_pct"], m_assess["confirmation_level"])
                    if current_root_id:
                        entity_root_touches[nid].add(current_root_id)
                    add_edge(cur_id, nid, rel_name, m_assess)
                    record_connection(cur_id, nid, rel_name, m_assess)

            for prof_name in (data.get("found_profiles") or {}):
                m_assess = assess_link_confirmation("username", targ, f"{tname}:active_profile", independent_anchors=0)
                nid = add_node("platform", f"{prof_name}:{targ}", f"{prof_name} ({targ})", m_assess["link_confidence_pct"], m_assess["confirmation_level"])
                add_edge(cur_id, nid, "active_profile", m_assess)

            for tg in (data.get("telegram_handles") or [])[:5] + (data.get("mentioned_handles") or [])[:5]:
                if isinstance(tg, str) and tg.strip():
                    h = tg.strip().lstrip("@")
                    m_assess = assess_link_confirmation("social", h, f"{tname}:mention", independent_anchors=1)
                    nid = add_node("social", f"telegram:{h}", f"tg:@{h}", m_assess["link_confidence_pct"], m_assess["confirmation_level"])
                    add_edge(cur_id, nid, f"{tname}:mention", m_assess)
                    record_connection(cur_id, nid, f"{tname}:mention", m_assess)

            for cve in (data.get("vulns") or [])[:6]:
                nid = add_node("cve", str(cve), str(cve), 94, "direct_verified")
                add_edge(cur_id, nid, "vulnerable_to", {"confirmation_level": "direct_verified", "link_confidence_pct": 94})

            for w in (data.get("cioh_cluster_addresses") or [])[:5] + (data.get("crypto_addresses") or [])[:4]:
                if isinstance(w, str) and w.strip():
                    is_cioh = w in (data.get("cioh_cluster_addresses") or [])
                    lvl = "direct_verified" if is_cioh else "indirect_intersection"
                    nid = add_node("crypto", w.strip(), w.strip()[:14] + "...", 90 if is_cioh else 80, lvl)
                    add_edge(cur_id, nid, f"{tname}:wallet_link", {"confirmation_level": lvl, "link_confidence_pct": 90 if is_cioh else 80})

            if data.get("gps_decimal"):
                nid = add_node("gps", str(data["gps_decimal"]), str(data["gps_decimal"]), 96, "direct_verified")
                add_edge(cur_id, nid, "exif_gps_location", {"confirmation_level": "direct_verified", "link_confidence_pct": 96})

        for piv in sub.get("pivots", []):
            process_subreport(piv, cur_id)

    for rep in reports:
        current_root_id = f"{rep.get('category', '')}:{rep.get('target', '')}"
        process_subreport(rep, None)

    timeline_events.sort(key=lambda e: e["timestamp"])
    cross_target_overlaps = [
        {
            "entity": eid,
            "shared_across_targets": sorted(roots),
            "target_count": len(roots),
        }
        for eid, roots in entity_root_touches.items()
        if len(roots) >= 2
    ]
    cross_target_overlaps.sort(key=lambda x: x["target_count"], reverse=True)

    corroborated = [
        {"claim": claim, "sources": sorted(set(srcs)), "source_count": len(set(srcs))}
        for claim, srcs in signal_sources.items()
        if len(set(srcs)) >= 2
    ]
    corroborated.sort(key=lambda x: x["source_count"], reverse=True)

    # Boost nodes confirmed across multiple root/pivot paths (cross-target overlap!)
    in_degree = Counter(e["target"] for e in edges)
    for nid, n in nodes.items():
        if in_degree[nid] >= 2 and n["confirmation_level"] == "hypothesis_homonym_risk":
            n["confirmation_level"] = "indirect_intersection"
            n["confidence"] = min(92, n["confidence"] + 18)

    if any(possible_homonym_hypotheses):
        next_recommendations.append(
            f"Manually verify {len(possible_homonym_hypotheses)} homonym/uncorroborated hypotheses before attributing them to the target."
        )
    if any(r for r in risk_indicators if "CVEs" in r):
        next_recommendations.append("Inspect discovered CVEs via `cve` category for EPSS/KEV exploitability.")
    if any(f["key"] == "analytics_ids" for f in high_value_findings):
        next_recommendations.append("Pivot on extracted GA/GTM/AdSense pub-IDs to uncover co-owned domains.")

    primary_ok = sum(
        1 for rep in reports for r in rep.get("tool_results", []) if r.get("status") == "ok"
    )
    primary_total = sum(len(rep.get("tool_results", [])) for rep in reports)

    return {
        "coverage": {
            "primary_tools_succeeded": primary_ok,
            "primary_tools_total": primary_total,
            "total_graph_nodes": len(nodes),
            "total_graph_edges": len(edges),
            "tech_status_breakdown": dict(tech_status_counts),
        },
        "risk_indicators": sorted(set(risk_indicators)),
        "corroborated_facts": corroborated[:25],
        "cross_target_overlaps": cross_target_overlaps[:30],
        "confirmed_connections": sorted(confirmed_connections, key=lambda x: x["link_confidence_pct"], reverse=True)[:40],
        "possible_homonym_hypotheses": sorted(possible_homonym_hypotheses, key=lambda x: x["link_confidence_pct"], reverse=True)[:30],
        "timeline_events": timeline_events[:60],
        "ioc_bundle": {k: sorted(v)[:100] for k, v in sorted(ioc_sets.items()) if v},
        "high_value_findings": high_value_findings[:50],
        "recommended_next_steps": next_recommendations,
        "knowledge_graph": {
            "nodes": list(nodes.values())[:120],
            "edges": edges[:200],
        },
    }
