"""Obsidian Vault (.zip) exporter with native .obsidian configs, clean Graph View, Canvas board & [[WikiLinks]]."""

import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Dict, List, Set, Tuple
import zipfile

from core.confidence import TECH_STATUS_RU

# Obsidian graph.json integer RGB colors (0xRRGGBB)
CATEGORY_COLORS = {
    "ip": 0x38BDF8,       # Sky Blue
    "domain": 0xA78BFA,   # Purple
    "email": 0xF472B6,    # Pink
    "username": 0x34D399, # Emerald
    "social": 0xFBBF24,   # Amber
    "crypto": 0xFB923C,   # Orange
    "cve": 0xEF4444,      # Red
    "gps": 0x22D3EE,      # Cyan
    "person": 0xE879F9,   # Magenta
    "company": 0x60A5FA,  # Blue
    "hash": 0xF87171,     # Coral
    "file": 0x94A3B8,     # Slate
    "platform": 0x64748B, # Muted Slate
    "asn": 0x2DD4BF,      # Teal
    "number": 0xA3E635,   # Lime
    "url": 0x818CF8,      # Indigo
}

# Obsidian Canvas color preset IDs ("1"=red,"2"=orange,"3"=yellow,"4"=green,"5"=cyan,"6"=purple)
CANVAS_COLORS = {
    "cve": "1",
    "hash": "1",
    "crypto": "2",
    "social": "3",
    "number": "3",
    "username": "4",
    "person": "4",
    "ip": "5",
    "gps": "5",
    "asn": "5",
    "domain": "6",
    "email": "6",
    "company": "6",
}


def _short_id(seed: str) -> str:
    return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:16]


def _safe_note_stem(cat: str, val: str) -> str:
    clean_val = re.sub(r'[\\/:*?"<>|\[\]#^]+', "_", str(val)).strip(" .")
    if len(clean_val) > 56:
        clean_val = clean_val[:56]
    return f"{clean_val} ({cat})"


def _collect_entity_details(report: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    details: Dict[str, Dict[str, Any]] = {}

    def walk(sub: Dict[str, Any]) -> None:
        if sub.get("sub_reports"):
            for sr in sub["sub_reports"]:
                walk(sr)
            return
        nid = f"{sub.get('category', '')}:{sub.get('target', '')}"
        entry = details.setdefault(nid, {"tool_results": [], "site_pivots": []})
        entry["tool_results"].extend(sub.get("tool_results", []) or [])
        entry["site_pivots"].extend(sub.get("site_pivots", []) or [])
        for piv in sub.get("pivots", []) or []:
            walk(piv)

    walk(report)
    return details


def _format_value_md(val: Any) -> str:
    if isinstance(val, list):
        if not val:
            return "—"
        if all(not isinstance(x, (dict, list)) for x in val):
            return ", ".join(f"`{x}`" for x in val[:15]) + (f" (+{len(val)-15})" if len(val) > 15 else "")
        return json.dumps(val[:8], ensure_ascii=False)
    if isinstance(val, dict):
        parts = [f"{k}={v}" for k, v in list(val.items())[:8]]
        return "; ".join(parts)
    s = str(val)
    return s[:280] + "..." if len(s) > 280 else s


def _build_canvas(
    node_map: Dict[str, Dict[str, Any]],
    edges: List[Dict[str, Any]],
    rel_paths: Dict[str, str],
) -> str:
    """Build an Obsidian native .canvas board positioning nodes radially around primary target(s)."""
    canvas_nodes: List[Dict[str, Any]] = []
    canvas_edges: List[Dict[str, Any]] = []
    node_ids = list(node_map.keys())[:70]
    nid_to_cid = {nid: _short_id(f"cnode:{nid}") for nid in node_ids}

    total = max(1, len(node_ids) - 1)
    for idx, nid in enumerate(node_ids):
        n = node_map[nid]
        cat = str(n.get("category", "entity"))
        if idx == 0:
            x, y = 0, 0
        else:
            ring = 1 if idx <= 12 else (2 if idx <= 32 else 3)
            radius = ring * 440
            angle = (2 * math.pi * idx) / total
            x = int(math.cos(angle) * radius)
            y = int(math.sin(angle) * radius)

        node_obj: Dict[str, Any] = {
            "id": nid_to_cid[nid],
            "type": "file",
            "file": rel_paths[nid],
            "x": x,
            "y": y,
            "width": 300,
            "height": 150,
        }
        if cat in CANVAS_COLORS:
            node_obj["color"] = CANVAS_COLORS[cat]
        canvas_nodes.append(node_obj)

    seen_ce: Set[Tuple[str, str, str]] = set()
    for e in edges[:150]:
        s, t = e.get("source", ""), e.get("target", "")
        if s not in nid_to_cid or t not in nid_to_cid or s == t:
            continue
        rel = str(e.get("relation", "link")).split(":")[-1]
        k = (s, t, rel)
        if k in seen_ce:
            continue
        seen_ce.add(k)
        is_hyp = e.get("confirmation_level") == "hypothesis_homonym_risk"
        canvas_edges.append({
            "id": _short_id(f"cedge:{s}:{t}:{rel}"),
            "fromNode": nid_to_cid[s],
            "fromSide": "right",
            "toNode": nid_to_cid[t],
            "toSide": "left",
            "color": "6" if is_hyp else "5",
            "label": f"{rel} (?)" if is_hyp else rel,
        })

    return json.dumps({"nodes": canvas_nodes, "edges": canvas_edges}, indent=2, ensure_ascii=False)


def _build_workspace_json(first_file: str, mobile: bool = False) -> str:
    """Create Obsidian workspace / workspace-mobile JSON opening Overview + Canvas + Graph View immediately."""
    tabs = [
        {
            "id": _short_id("tab_canvas"),
            "type": "leaf",
            "state": {
                "type": "canvas",
                "state": {"file": "Investigation Board.canvas"},
                "icon": "lucide-layout-dashboard",
                "title": "Investigation Board",
            },
        },
        {
            "id": _short_id("tab_overview"),
            "type": "leaf",
            "state": {
                "type": "markdown",
                "state": {"file": first_file, "mode": "preview", "source": False, "backlinks": True},
                "icon": "lucide-file",
                "title": "Investigation Overview",
            },
        },
        {
            "id": _short_id("tab_graph"),
            "type": "leaf",
            "state": {
                "type": "graph",
                "state": {},
                "icon": "lucide-git-fork",
                "title": "Graph",
            },
        },
    ]

    ws: Dict[str, Any] = {
        "main": {
            "id": _short_id("main_split"),
            "type": "split",
            "children": [
                {
                    "id": _short_id("main_tabs"),
                    "type": "tabs",
                    "children": tabs,
                    "currentTab": 2,
                }
            ],
            "direction": "vertical",
        },
        "left": {
            "id": _short_id("left_split"),
            "type": "mobile-drawer" if mobile else "split",
            "children": [
                {
                    "id": _short_id("leaf_explorer"),
                    "type": "leaf",
                    "state": {
                        "type": "file-explorer",
                        "state": {"sortOrder": "alphabetical", "autoReveal": False},
                        "icon": "lucide-folder-closed",
                        "title": "Files",
                    },
                },
                {
                    "id": _short_id("leaf_search"),
                    "type": "leaf",
                    "state": {"type": "search", "state": {"query": ""}, "icon": "lucide-search", "title": "Search"},
                },
                {
                    "id": _short_id("leaf_tags"),
                    "type": "leaf",
                    "state": {"type": "tag", "state": {"useHierarchy": True}, "icon": "lucide-tags", "title": "Tags"},
                },
            ],
            "currentTab": 0,
        },
        "right": {
            "id": _short_id("right_split"),
            "type": "mobile-drawer" if mobile else "split",
            "children": [
                {
                    "id": _short_id("leaf_backlinks"),
                    "type": "leaf",
                    "state": {"type": "backlink", "state": {}, "icon": "links-coming-in", "title": "Backlinks"},
                },
                {
                    "id": _short_id("leaf_outgoing"),
                    "type": "leaf",
                    "state": {"type": "outgoing-link", "state": {}, "icon": "links-going-out", "title": "Outgoing links"},
                },
                {
                    "id": _short_id("leaf_outline"),
                    "type": "leaf",
                    "state": {"type": "outline", "state": {}, "icon": "lucide-list", "title": "Outline"},
                },
            ],
            "currentTab": 0,
        },
        "active": _short_id("tab_graph"),
        "lastOpenFiles": ["Investigation Board.canvas", first_file],
    }
    return json.dumps(ws, indent=2, ensure_ascii=False)


def export_obsidian_vault_zip(report: Dict[str, Any], out_zip_path: Path) -> Path:
    """Create a complete, cleanly structured Obsidian Vault (.zip) ready for Mobile & Desktop."""
    out_zip_path.parent.mkdir(parents=True, exist_ok=True)
    intel = report.get("intelligence_summary") or {}
    kg = intel.get("knowledge_graph") or {"nodes": [], "edges": []}
    nodes: List[Dict[str, Any]] = kg.get("nodes") or []
    edges: List[Dict[str, Any]] = kg.get("edges") or []

    root_cat = str(report.get("category", "unknown"))
    root_target = str(report.get("target", ""))
    root_nid = f"{root_cat}:{root_target}"
    node_map: Dict[str, Dict[str, Any]] = {n["id"]: n for n in nodes if isinstance(n, dict) and n.get("id")}
    if root_cat != "unified" and root_nid not in node_map:
        node_map[root_nid] = {
            "id": root_nid,
            "category": root_cat,
            "value": root_target,
            "label": root_nid,
            "confidence": 100,
            "confirmation_level": "direct_verified",
        }

    # Ensure unique note stems and clean relative vault paths
    stem_map: Dict[str, str] = {}
    rel_paths: Dict[str, str] = {}
    used_stems: Set[str] = set()
    for nid, n in node_map.items():
        cat = str(n.get("category", "entity"))
        val = str(n.get("value", nid))
        stem = _safe_note_stem(cat, val)
        if stem.lower() in used_stems:
            stem = f"{stem}_{_short_id(nid)[:4]}"
        used_stems.add(stem.lower())
        stem_map[nid] = stem
        rel_paths[nid] = f"Entities/{cat}/{stem}.md"

    outgoing: Dict[str, List[Tuple[str, str, str, int]]] = {nid: [] for nid in node_map}
    incoming: Dict[str, List[Tuple[str, str, str, int]]] = {nid: [] for nid in node_map}
    for e in edges:
        s, t = e.get("source", ""), e.get("target", "")
        rel = str(e.get("relation", "linked_to"))
        clvl = str(e.get("confirmation_level", "indirect_intersection"))
        lpct = int(e.get("link_confidence_pct", 80) or 80)
        if s in node_map and t in node_map and s != t:
            outgoing[s].append((t, rel, clvl, lpct))
            incoming[t].append((s, rel, clvl, lpct))

    entity_details = _collect_entity_details(report)
    ts = report.get("generated_at_utc", "")

    with zipfile.ZipFile(out_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # 1. Native Obsidian core configuration (.obsidian/) matching real Obsidian vaults
        zf.writestr(".obsidian/app.json", json.dumps({"alwaysUpdateLinks": True}, indent=2))
        zf.writestr(".obsidian/appearance.json", json.dumps({"showRibbon": True}, indent=2))
        zf.writestr(".obsidian/core-plugins.json", json.dumps({
            "file-explorer": True,
            "global-search": True,
            "switcher": True,
            "graph": True,
            "backlink": True,
            "canvas": True,
            "outgoing-link": True,
            "tag-pane": True,
            "properties": True,
            "page-preview": True,
            "command-palette": True,
            "bookmarks": True,
            "outline": True,
            "word-count": True,
            "file-recovery": True,
        }, indent=2))

        color_groups = [
            {"query": f"path:Entities/{cat}", "color": {"a": 1, "rgb": rgb}}
            for cat, rgb in CATEGORY_COLORS.items()
        ]
        color_groups.append({"query": "tag:#risk-homonym", "color": {"a": 1, "rgb": 0xA855F7}})

        # Note: exclude Overview from graph hairball, disable tag nodes, keep labels visible (-2)
        graph_cfg = {
            "collapse-filter": False,
            "search": '-file:"00 - Investigation Overview"',
            "showTags": False,
            "showAttachments": False,
            "hideUnresolved": False,
            "showOrphans": True,
            "collapse-color-groups": False,
            "colorGroups": color_groups,
            "collapse-display": False,
            "showArrow": True,
            "textFadeMultiplier": -2,
            "nodeSizeMultiplier": 1.35,
            "lineSizeMultiplier": 1.4,
            "collapse-forces": False,
            "centerStrength": 0.35,
            "repelStrength": 10.5,
            "linkStrength": 1.0,
            "linkDistance": 150,
            "scale": 0.85,
            "close": False,
        }
        zf.writestr(".obsidian/graph.json", json.dumps(graph_cfg, indent=2))
        zf.writestr(".obsidian/workspace.json", _build_workspace_json("00 - Investigation Overview.md", mobile=False))
        zf.writestr(".obsidian/workspace-mobile.json", _build_workspace_json("00 - Investigation Overview.md", mobile=True))

        # 2. Native Obsidian Canvas Board
        zf.writestr("Investigation Board.canvas", _build_canvas(node_map, edges, rel_paths))

        # 3. Clean Investigation Overview Note (not linked back from child entities so Graph stays pure!)
        cov = intel.get("coverage") or {}
        risks = intel.get("risk_indicators") or []
        corrob = intel.get("corroborated_facts") or []
        overlaps = intel.get("cross_target_overlaps") or []
        confirmed_conns = intel.get("confirmed_connections") or []
        homonym_hyps = intel.get("possible_homonym_hypotheses") or []
        timeline = intel.get("timeline_events") or []
        recs = intel.get("recommended_next_steps") or []

        ov_lines = [
            "---",
            f'target: "{root_target.replace(chr(34), "")}"',
            f"category: {root_cat}",
            f"generated_utc: {ts}",
            "tags: [osint, seewarrior, overview]",
            "---",
            "",
            f"# Investigation Overview: `{root_target}`",
            "",
            f"- **Visual Board:** [[Investigation Board.canvas|Open Investigation Board]]",
            f"- **Generated (UTC):** {ts}",
            f"- **Graph Entities:** {len(node_map)} | **Links:** {len(edges)}",
            f"- **Confirmed Connections:** {len(confirmed_conns)} | **Homonym Hypotheses:** {len(homonym_hyps)}",
            f"- **Tools Succeeded:** {cov.get('primary_tools_succeeded', 0)}/{cov.get('primary_tools_total', 0)}",
            "",
        ]
        if overlaps:
            ov_lines.append("## Cross-Target Overlaps")
            for o in overlaps:
                ov_lines.append(f"- `{o['entity']}` shared by **{o['target_count']}** targets ({', '.join(o['shared_across_targets'])})")
            ov_lines.append("")
        if confirmed_conns:
            ov_lines.append("## Подтверждённые пересечения")
            for c in confirmed_conns[:25]:
                s_stem = stem_map.get(c["from"], c["from"])
                t_stem = stem_map.get(c["to"], c["to"])
                ov_lines.append(f"- [[{s_stem}]] -> [[{t_stem}]] (`{c['confirmation_level']}`, {c['link_confidence_pct']}%, `{c['relation']}`)")
            ov_lines.append("")
        if homonym_hyps:
            ov_lines.append("## Возможные совпадения / Риск омонима")
            for c in homonym_hyps[:25]:
                s_stem = stem_map.get(c["from"], c["from"])
                t_stem = stem_map.get(c["to"], c["to"])
                ov_lines.append(f"- [HYPOTHESIS] [[{s_stem}]] -> [[{t_stem}]] ({c['link_confidence_pct']}%, {', '.join(c.get('penalty_reasons') or [])})")
            ov_lines.append("")
        if risks:
            ov_lines.append("## Risk & Threat Indicators")
            ov_lines.extend(f"- **[RISK]** {r}" for r in risks)
            ov_lines.append("")
        if corrob:
            ov_lines.append("## Corroborated Multi-Tool Facts")
            for c in corrob:
                ov_lines.append(f"- `{c['claim']}` ({c['source_count']} tools: {', '.join(c['sources'])})")
            ov_lines.append("")
        if timeline:
            ov_lines.append("## Chronological Timeline")
            for ev in timeline[:25]:
                ov_lines.append(f"- `{ev['timestamp']}` — **{ev['event']}** `{ev['entity']}` ({ev['source']})")
            ov_lines.append("")
        if recs:
            ov_lines.append("## Recommended Next Steps")
            ov_lines.extend(f"- {r}" for r in recs)
            ov_lines.append("")

        ov_lines.append("## Entity Index")
        for nid, n in sorted(node_map.items(), key=lambda kv: (kv[1].get("category", ""), kv[1].get("value", ""))):
            clvl = n.get("confirmation_level", "direct_verified")
            ov_lines.append(f"- `{n.get('category')}`: [[{stem_map[nid]}]] ({n.get('confidence', 80)}%, `{clvl}`)")
        ov_lines.append("")

        zf.writestr("00 - Investigation Overview.md", "\n".join(ov_lines))

        # 4. Individual Entity Notes with clean entity-to-entity [[WikiLinks]]
        for nid, n in node_map.items():
            cat = str(n.get("category", "entity"))
            val = str(n.get("value", nid))
            conf = n.get("confidence", 80)
            clvl = str(n.get("confirmation_level", "direct_verified"))
            det = entity_details.get(nid, {"tool_results": [], "site_pivots": []})

            tags = ["osint", f"cat-{cat}", f"confirm-{clvl}"]
            if clvl == "hypothesis_homonym_risk":
                tags.append("risk-homonym")

            lines = [
                "---",
                f"category: {cat}",
                f'entity: "{val.replace(chr(34), "")}"',
                f"confidence: {conf}",
                f"confirmation_level: {clvl}",
                f"tags: [{', '.join(tags)}]",
                "---",
                "",
                f"# {cat.upper()}: `{val}`",
                "",
                f"- **Category:** `{cat}`",
                f"- **Confirmation:** `{clvl}` (**{conf}%**)",
                "",
            ]

            out_links = outgoing.get(nid, [])
            in_links = incoming.get(nid, [])
            if out_links or in_links:
                lines.append("## Connected Entities")
                seen_conn: Set[Tuple[str, str]] = set()
                for target_nid, rel, link_lvl, lpct in out_links:
                    if (target_nid, rel) not in seen_conn:
                        seen_conn.add((target_nid, rel))
                        rel_short = rel.split(":")[-1]
                        tag_txt = " ⚠️ гипотеза" if link_lvl == "hypothesis_homonym_risk" else ""
                        lines.append(f"- [[{stem_map[target_nid]}]] — `{rel_short}` ({lpct}%{tag_txt})")
                for src_nid, rel, link_lvl, lpct in in_links:
                    if (src_nid, f"in:{rel}") not in seen_conn:
                        seen_conn.add((src_nid, f"in:{rel}"))
                        rel_short = rel.split(":")[-1]
                        tag_txt = " ⚠️ гипотеза" if link_lvl == "hypothesis_homonym_risk" else ""
                        lines.append(f"- [[{stem_map[src_nid]}]] — `<- {rel_short}` ({lpct}%{tag_txt})")
                lines.append("")

            tool_results = [tr for tr in det.get("tool_results", []) if tr.get("status") in ("ok", "partial")]
            if tool_results:
                lines.append("## Intelligence Findings")
                for tr in tool_results:
                    t_st = tr.get("tech_status") or "found"
                    t_ru = TECH_STATUS_RU.get(t_st, t_st)
                    lines.append(f"### {tr.get('tool_name')} (`{t_ru}`)")
                    if tr.get("source_url"):
                        lines.append(f"Source: {tr['source_url']}")
                    lines.append("")
                    tconf = tr.get("confidence_pct") or {}
                    data_items = [
                        (k, v) for k, v in (tr.get("data") or {}).items()
                        if v not in (None, "", [], {})
                    ]
                    if data_items:
                        lines.append("| Parameter | Value | Confidence |")
                        lines.append("| :--- | :--- | ---: |")
                        for k, v in data_items:
                            fmt_v = _format_value_md(v).replace("|", "\\|").replace("\n", " ")
                            lines.append(f"| **{k}** | {fmt_v} | {tconf.get(k, 0)}% |")
                        lines.append("")

            site_pivots = det.get("site_pivots") or []
            if site_pivots:
                lines.append("## Curated OSINT Links")
                lines.extend(f"- {u}" for u in dict.fromkeys(site_pivots))
                lines.append("")

            zf.writestr(rel_paths[nid], "\n".join(lines))

    return out_zip_path
