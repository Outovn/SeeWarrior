from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import threading
from typing import Any, Callable, Dict, List, Set, Tuple

from core.confidence import TECH_STATUS_RU, classify_tech_status, score_tool_result
from core.correlator import extract_pivots_detailed
from core.exporters import export_csv_tables, export_graphml, export_iocs_txt
from core.input_parser import parse_target_block
from core.intelligence import synthesize_intelligence, synthesize_unified_intelligence
from core.obsidian_export import export_obsidian_vault_zip
from core.report_html import write_html_report
from tools.base import ToolRegistry, ToolResult
from tools.site_loader import load_site_pivots

ROOT = Path(__file__).resolve().parent.parent
_RUN_DIR_LOCK = threading.Lock()


def detect_target_type(target: str) -> str:
    t = target.strip()
    if re.match(r"^\s*-?\d{1,2}(?:\.\d+)?\s*,\s*-?\d{1,3}(?:\.\d+)?\s*$", t):
        return "gps"
    if re.match(r"^[A-HJ-NPR-Z0-9]{17}$", t, re.IGNORECASE):
        return "vin"
    if re.match(r"^\d{9}$", t):
        return "vessel"
    if re.match(r"^CVE-\d{4}-\d{4,}$", t, re.IGNORECASE):
        return "cve"
    if re.match(r"^AS\d{1,7}$", t, re.IGNORECASE):
        return "asn"
    if re.match(r"^\d{6}$", t):
        return "bin"
    if re.match(r"^https?://", t, re.IGNORECASE):
        return "url"
    if re.match(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$", t):
        return "mac"
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", t):
        return "hash"
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", t):
        return "email"
    if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", t) or (":" in t and "/" not in t and not t.lower().startswith(("telegram:", "tiktok:", "instagram:", "vk:", "x:", "youtube:", "bluesky:", "mastodon:", "reddit:"))):
        return "ip"
    if ":" in t and t.split(":", 1)[0].lower() in {"telegram", "tiktok", "instagram", "vk", "x", "youtube", "bluesky", "mastodon", "reddit"}:
        return "social"
    if re.match(r"^\+?[\d\s\-()]{7,18}$", t):
        return "number"
    if re.match(r"^(0x[a-fA-F0-9]{40}|(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,59}|T[A-Za-z1-9]{33}|(EQ|UQ)[A-Za-z0-9_-]{46})$", t):
        return "crypto"
    if Path(t).exists() and Path(t).is_file():
        return "file"
    if "." in t and " " not in t and not t.startswith("@"):
        return "domain"
    if " " in t and len(t.split()) >= 2 and not t.startswith("@"):
        return "person"
    return "username"


def _render_markdown_report(report: Dict[str, Any]) -> str:
    intel = report.get("intelligence_summary") or {}
    cov = intel.get("coverage") or {}
    t_brk = cov.get("tech_status_breakdown") or {}

    md_lines = [
        f"# OSINT Intelligence Dossier: `{report['target']}` ({report['category']})",
        f"- Generated (UTC): {report['generated_at_utc']}",
        f"- Tools Succeeded: {cov.get('primary_tools_succeeded', 0)}/{cov.get('primary_tools_total', len(report.get('tool_results', [])))}",
        f"- Knowledge Graph: {cov.get('total_graph_nodes', 0)} entities, {cov.get('total_graph_edges', 0)} links",
    ]
    if t_brk:
        brk_str = ", ".join(f"{TECH_STATUS_RU.get(k, k)}: {v}" for k, v in sorted(t_brk.items()))
        md_lines.append(f"- Technical Check Statuses: {brk_str}")
    md_lines.append("")

    conf_conns = intel.get("confirmed_connections") or []
    if conf_conns:
        md_lines.append("## Подтверждённые пересечения")
        for c in conf_conns:
            md_lines.append(f"- `{c['from']}` -> `{c['to']}` (**{c['confirmation_label_ru']}**, {c['link_confidence_pct']}%, `{c['relation']}`)")
        md_lines.append("")

    hom_hyps = intel.get("possible_homonym_hypotheses") or []
    if hom_hyps:
        md_lines.append("## Возможные совпадения / Риск омонима (требует проверки глазами)")
        for c in hom_hyps:
            pen = ", ".join(c.get("penalty_reasons") or [])
            md_lines.append(f"- `{c['from']}` -> `{c['to']}` (**риск: {c['homonym_risk']}**, {c['link_confidence_pct']}%, причины: {pen or 'нет второго якоря'})")
        md_lines.append("")

    risks = intel.get("risk_indicators") or []
    if risks:
        md_lines.append("## Risk & Threat Indicators")
        md_lines.extend(f"- **[RISK]** {r}" for r in risks)
        md_lines.append("")

    corroborated = intel.get("corroborated_facts") or []
    if corroborated:
        md_lines.append("## Corroborated Cross-Tool Signals")
        for c in corroborated:
            md_lines.append(f"- `{c['claim']}` (confirmed by {c['source_count']} tools: {', '.join(c['sources'])})")
        md_lines.append("")

    recs = intel.get("recommended_next_steps") or []
    if recs:
        md_lines.append("## Recommended Investigative Next Steps")
        md_lines.extend(f"- {r}" for r in recs)
        md_lines.append("")

    def append_tools(tool_list: List[Dict[str, Any]]) -> None:
        for tr in tool_list:
            t_st = tr.get("tech_status") or "not_found"
            t_ru = TECH_STATUS_RU.get(t_st, t_st)
            md_lines.append(f"### {tr['tool_name']} (`{t_ru}` / `{tr['status']}`)")
            if tr.get("source_url"):
                md_lines.append(f"- Source: {tr['source_url']}")
            if tr.get("error"):
                md_lines.append(f"- Error/Note: `{tr['error']}`")
            data = tr.get("data") or {}
            conf = tr.get("confidence_pct") or {}
            for k, v in data.items():
                md_lines.append(f"- **{k}**: `{v}` — **{conf.get(k, 0)}% valid**")
            md_lines.append("")

    def append_pivots(pivs: List[Dict[str, Any]], level: int = 1) -> None:
        for p in pivs:
            la = p.get("link_assessment") or {}
            clvl = la.get("confirmation_level", "")
            lpct = la.get("link_confidence_pct", "")
            md_lines.append(f"## Pivot (Depth {level}): `{p['category']}:{p['target']}` ({p.get('pivot_reason', '')} | {clvl} {lpct}%)")
            append_tools([t for t in p.get("tool_results", []) if t.get("status") in ("ok", "partial")])
            if p.get("pivots"):
                append_pivots(p["pivots"], level + 1)

    if report.get("sub_reports"):
        for sr in report["sub_reports"]:
            md_lines.append(f"## Target: `{sr['category']}:{sr['target']}`")
            append_tools(sr.get("tool_results", []))
            if sr.get("pivots"):
                append_pivots(sr["pivots"])
    else:
        md_lines.append("## Findings (with validity probability %)")
        append_tools(report.get("tool_results", []))
        if report.get("pivots"):
            append_pivots(report["pivots"])

    if report.get("site_pivots"):
        md_lines.append("## Curated OSINT Pivot URLs")
        md_lines.extend(f"- {u}" for u in report["site_pivots"])

    return "\n".join(md_lines) + "\n"


class OSINTOrchestrator:
    def __init__(self, offline: bool = False) -> None:
        self.config: Dict[str, Any] = json.loads(
            (ROOT / "config" / "settings.json").read_text(encoding="utf-8")
        )
        self.config["offline"] = offline

    def allocate_run_dir(self, base_reports_dir: Path | None = None) -> Path:
        """Allocate next sequential numeric folder `reports/<N>/` safely."""
        reports_root = base_reports_dir or (ROOT / "reports")
        with _RUN_DIR_LOCK:
            reports_root.mkdir(parents=True, exist_ok=True)
            existing = [
                int(p.name)
                for p in reports_root.iterdir()
                if p.is_dir() and p.name.isdigit()
            ]
            next_num = (max(existing) + 1) if existing else 1
            run_dir = reports_root / str(next_num)
            run_dir.mkdir(parents=True, exist_ok=True)
            return run_dir

    def _investigate_node(
        self,
        target: str,
        category: str | None,
        depth: int,
        max_depth: int,
        visited: Set[Tuple[str, str]],
        on_tool_done: Callable[[str, Dict[str, Any]], None] | None,
        pivot_reason: str = "",
        link_assessment: Dict[str, Any] | None = None,
        include_tools: Set[str] | None = None,
        exclude_tools: Set[str] | None = None,
    ) -> Dict[str, Any]:
        cat = category or detect_target_type(target)
        clean_target = target.strip()
        visited.add((cat, clean_target))

        tools = ToolRegistry.discover(cat)
        if include_tools:
            tools = [t for t in tools if t.name in include_tools]
        if exclude_tools:
            tools = [t for t in tools if t.name not in exclude_tools]
        results: List[Dict[str, Any]] = []

        max_workers = min(self.config.get("max_workers", 12), max(1, len(tools)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_map = {pool.submit(tool.run, clean_target, self.config): tool for tool in tools}
            for fut in as_completed(future_map):
                tool = future_map[fut]
                try:
                    res: ToolResult = fut.result()
                except Exception as exc:
                    res = ToolResult(tool.name, cat, clean_target, "error", error=str(exc))
                res.confidence_pct = score_tool_result(res.tool_name, res.status, res.data, target=clean_target)
                if not res.tech_status:
                    res.tech_status = classify_tech_status(res.status, res.error, res.data)
                res_dict = asdict(res)
                results.append(res_dict)
                if on_tool_done:
                    on_tool_done(f"{cat}:{tool.name} ({clean_target})", res_dict)

        results.sort(key=lambda r: (0 if r.get("status") == "ok" else 1, r.get("tool_name", "")))

        node_report: Dict[str, Any] = {
            "target": clean_target,
            "category": cat,
            "depth": depth,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "tool_results": results,
            "site_pivots": load_site_pivots(cat, clean_target),
            "pivots": [],
        }
        if pivot_reason:
            node_report["pivot_reason"] = pivot_reason
        if link_assessment:
            node_report["link_assessment"] = link_assessment

        # Anti-homonym depth brake: do not recurse deeper from high-homonym-risk uncorroborated nodes at depth >= 1
        allow_deeper = depth < max_depth
        if depth >= 1 and link_assessment and link_assessment.get("homonym_risk") == "high":
            allow_deeper = False

        if allow_deeper:
            candidates = extract_pivots_detailed(cat, clean_target, results, max_pivots=6)
            for cand in candidates:
                p_cat, p_target = cand["category"], cand["target"]
                if (p_cat, p_target) in visited:
                    continue
                child = self._investigate_node(
                    p_target,
                    category=p_cat,
                    depth=depth + 1,
                    max_depth=max_depth,
                    visited=visited,
                    on_tool_done=on_tool_done,
                    pivot_reason=cand["reason"],
                    link_assessment={
                        "confirmation_level": cand["confirmation_level"],
                        "link_confidence_pct": cand["link_confidence_pct"],
                        "homonym_risk": cand["homonym_risk"],
                        "penalty_reasons": cand["penalty_reasons"],
                    },
                    include_tools=include_tools,
                    exclude_tools=exclude_tools,
                )
                node_report["pivots"].append(child)

        return node_report

    def investigate(
        self,
        target: str,
        category: str | None = None,
        pivot: bool = False,
        on_tool_done: Callable[[str, Dict[str, Any]], None] | None = None,
        max_depth: int = 2,
        include_tools: Set[str] | None = None,
        exclude_tools: Set[str] | None = None,
    ) -> Dict[str, Any]:
        visited: Set[Tuple[str, str]] = set()
        effective_depth = max_depth if pivot else 0
        report = self._investigate_node(
            target=target,
            category=category,
            depth=0,
            max_depth=effective_depth,
            visited=visited,
            on_tool_done=on_tool_done,
            include_tools=include_tools,
            exclude_tools=exclude_tools,
        )
        report["intelligence_summary"] = synthesize_intelligence(report)
        return report

    def investigate_batch(
        self,
        raw_block: str,
        pivot: bool = True,
        on_tool_done: Callable[[str, Dict[str, Any]], None] | None = None,
        max_depth: int = 2,
        include_tools: Set[str] | None = None,
        exclude_tools: Set[str] | None = None,
    ) -> List[Dict[str, Any]]:
        tasks = parse_target_block(raw_block)
        reports = []
        for task in tasks:
            cat = task["category"] or None
            reports.append(
                self.investigate(
                    task["target"],
                    category=cat,
                    pivot=pivot,
                    on_tool_done=on_tool_done,
                    max_depth=max_depth,
                    include_tools=include_tools,
                    exclude_tools=exclude_tools,
                )
            )
        return reports

    def save_report(self, report: Dict[str, Any], run_dir: Path | None = None) -> tuple[Path, Path, Path]:
        target_dir = run_dir or self.allocate_run_dir()
        target_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", report["target"])[:80]
        stem = f"{report['category']}_{safe_name}"

        json_path = target_dir / f"{stem}.json"
        json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

        md_path = target_dir / f"{stem}.md"
        md_path.write_text(_render_markdown_report(report), encoding="utf-8")

        html_path = target_dir / f"{stem}.html"
        write_html_report(report, html_path)

        obsidian_zip_path = target_dir / f"{stem}_obsidian_vault.zip"
        export_obsidian_vault_zip(report, obsidian_zip_path)
        return json_path, md_path, html_path

    def save_unified_batch(
        self,
        reports: List[Dict[str, Any]],
        run_dir: Path | None = None,
    ) -> Dict[str, Any]:
        """Save each target report + 1 unified dossier (JSON/MD/HTML/Obsidian .zip) inside `reports/<N>/`."""
        target_dir = run_dir or self.allocate_run_dir()
        target_dir.mkdir(parents=True, exist_ok=True)

        individual_files: List[Dict[str, Path]] = []
        for rep in reports:
            jp, mp, hp = self.save_report(rep, run_dir=target_dir)
            zp = self.get_obsidian_vault_path(rep, run_dir=target_dir)
            individual_files.append({"json": jp, "md": mp, "html": hp, "zip": zp})

        target_label = " + ".join(f"{r['category']}:{r['target']}" for r in reports[:4])
        if len(reports) > 4:
            target_label += f" (+{len(reports) - 4} more)"

        unified_report: Dict[str, Any] = {
            "target": target_label or "batch",
            "category": "unified",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "sub_reports": reports,
            "tool_results": [],
            "site_pivots": sorted({u for r in reports for u in r.get("site_pivots", [])}),
            "pivots": [],
            "intelligence_summary": synthesize_unified_intelligence(reports),
        }

        u_json = target_dir / "unified_dossier.json"
        u_json.write_text(json.dumps(unified_report, indent=2, ensure_ascii=False), encoding="utf-8")

        u_md = target_dir / "unified_dossier.md"
        u_md.write_text(_render_markdown_report(unified_report), encoding="utf-8")

        u_html = target_dir / "unified_dossier.html"
        write_html_report(unified_report, u_html)

        u_zip = target_dir / "unified_obsidian_vault.zip"
        export_obsidian_vault_zip(unified_report, u_zip)

        graphml_path = target_dir / "unified_graph.graphml"
        export_graphml(unified_report, graphml_path)
        entities_csv, edges_csv = export_csv_tables(unified_report, target_dir)
        iocs_path = target_dir / "iocs.txt"
        export_iocs_txt(unified_report, iocs_path)

        return {
            "run_dir": target_dir,
            "individual": individual_files,
            "unified_json": u_json,
            "unified_md": u_md,
            "unified_html": u_html,
            "unified_zip": u_zip,
            "graphml": graphml_path,
            "entities_csv": entities_csv,
            "edges_csv": edges_csv,
            "iocs_txt": iocs_path,
            "unified_report": unified_report,
        }

    def get_obsidian_vault_path(self, report: Dict[str, Any], run_dir: Path | None = None) -> Path:
        reports_dir = run_dir or (ROOT / "reports")
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", report["target"])[:80]
        return reports_dir / f"{report['category']}_{safe_name}_obsidian_vault.zip"
