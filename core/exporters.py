"""Analyst-ready exports: GraphML (Gephi/yEd/Cytoscape/Maltego), CSV node/edge tables & flat IoCs."""

import csv
import html
from pathlib import Path
from typing import Any, Dict, List


def export_graphml(report: Dict[str, Any], out_path: Path) -> Path:
    """Export Knowledge Graph to standard GraphML XML."""
    intel = report.get("intelligence_summary") or {}
    kg = intel.get("knowledge_graph") or {"nodes": [], "edges": []}
    nodes: List[Dict[str, Any]] = kg.get("nodes") or []
    edges: List[Dict[str, Any]] = kg.get("edges") or []

    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '  <key id="d_cat" for="node" attr.name="category" attr.type="string"/>',
        '  <key id="d_val" for="node" attr.name="value" attr.type="string"/>',
        '  <key id="d_conf" for="node" attr.name="confidence" attr.type="int"/>',
        '  <key id="d_lvl" for="node" attr.name="confirmation_level" attr.type="string"/>',
        '  <key id="e_rel" for="edge" attr.name="relation" attr.type="string"/>',
        '  <key id="e_lvl" for="edge" attr.name="confirmation_level" attr.type="string"/>',
        '  <graph id="SeeWarrior" edgedefault="directed">',
    ]
    for n in nodes:
        nid = html.escape(str(n.get("id", "")))
        cat = html.escape(str(n.get("category", "")))
        val = html.escape(str(n.get("value", "")))
        conf = int(n.get("confidence", 80) or 80)
        lvl = html.escape(str(n.get("confirmation_level", "direct_verified")))
        lines.extend([
            f'    <node id="{nid}">',
            f'      <data key="d_cat">{cat}</data>',
            f'      <data key="d_val">{val}</data>',
            f'      <data key="d_conf">{conf}</data>',
            f'      <data key="d_lvl">{lvl}</data>',
            '    </node>',
        ])

    for idx, e in enumerate(edges):
        src = html.escape(str(e.get("source", "")))
        dst = html.escape(str(e.get("target", "")))
        rel = html.escape(str(e.get("relation", "linked_to")))
        lvl = html.escape(str(e.get("confirmation_level", "indirect_intersection")))
        lines.extend([
            f'    <edge id="e{idx}" source="{src}" target="{dst}">',
            f'      <data key="e_rel">{rel}</data>',
            f'      <data key="e_lvl">{lvl}</data>',
            '    </edge>',
        ])

    lines.extend(["  </graph>", "</graphml>"])
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def export_csv_tables(report: Dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    """Export entities.csv and edges.csv for Excel, Neo4j, or Maltego import."""
    intel = report.get("intelligence_summary") or {}
    kg = intel.get("knowledge_graph") or {"nodes": [], "edges": []}

    entities_path = out_dir / "entities.csv"
    with entities_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "category", "value", "confidence_pct", "confirmation_level"])
        for n in kg.get("nodes") or []:
            w.writerow([n.get("id"), n.get("category"), n.get("value"), n.get("confidence"), n.get("confirmation_level")])

    edges_path = out_dir / "edges.csv"
    with edges_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["source", "target", "relation", "confirmation_level", "link_confidence_pct", "homonym_risk"])
        for e in kg.get("edges") or []:
            w.writerow([
                e.get("source"),
                e.get("target"),
                e.get("relation"),
                e.get("confirmation_level", ""),
                e.get("link_confidence_pct", ""),
                e.get("homonym_risk", ""),
            ])
    return entities_path, edges_path


def export_iocs_txt(report: Dict[str, Any], out_path: Path) -> Path:
    """Export deduplicated flat IoCs / artifacts grouped by type."""
    intel = report.get("intelligence_summary") or {}
    bundle = intel.get("ioc_bundle") or {}
    lines = ["# SeeWarrior Extracted Artifacts / IoCs", ""]
    for k, items in bundle.items():
        lines.append(f"## {k} ({len(items)})")
        lines.extend(str(x) for x in items)
        lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path
