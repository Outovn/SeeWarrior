"""Standalone OSINT Analyst Workbench HTML Dossier with Interactive Graph, Timeline, Overlaps & Multi-Filters."""

import html
import json
from pathlib import Path
from typing import Any, Dict, List

from core.confidence import TECH_STATUS_RU


def _render_tool_cards(tool_results: List[Dict[str, Any]], parent_cat: str = "") -> str:
    cards = []
    for tr in tool_results:
        name = html.escape(str(tr.get("tool_name", "")))
        cat = html.escape(str(tr.get("category") or parent_cat or ""))
        status = html.escape(str(tr.get("status", "")))
        t_status = str(tr.get("tech_status") or ("found" if status in ("ok", "partial") else ("skipped" if status == "skipped" else "not_found")))
        t_label = html.escape(TECH_STATUS_RU.get(t_status, t_status))
        src = html.escape(str(tr.get("source_url", "")))
        err = html.escape(str(tr.get("error", "")))
        data = tr.get("data") or {}
        conf = tr.get("confidence_pct") or {}

        rows_html = []
        max_pct = 0
        for k, v in data.items():
            pct = int(conf.get(k, 0) or 0)
            if pct > max_pct:
                max_pct = pct
            pct_cls = "hi" if pct >= 90 else ("mid" if pct >= 70 else "lo")
            val_fmt = html.escape(json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v))
            rows_html.append(
                f"<tr data-conf='{pct}'><td class='k'>{html.escape(str(k))}</td>"
                f"<td class='v'>{val_fmt}</td>"
                f"<td class='c'><span class='pct {pct_cls}'>{pct}%</span></td></tr>"
            )
        table_html = (
            f"<table>{''.join(rows_html)}</table>"
            if rows_html else f"<p class='empty'>{err or 'No parameters returned.'}</p>"
        )
        src_html = f'<p class="src">Source: <a href="{src}" target="_blank" rel="noopener">{src}</a></p>' if src else ""
        cards.append(
            f'<section class="card tool-card" data-cat="{cat}" data-status="{status}" '
            f'data-tech="{html.escape(t_status)}" data-maxconf="{max_pct}" data-name="{name.lower()}">'
            f'<h3><span>{name} <span class="cat-tag">{cat}</span></span> '
            f'<span><span class="badge tech-{html.escape(t_status)}">{t_label}</span> '
            f'<span class="badge {status}">{status}</span></span></h3>'
            f'{src_html}{table_html}</section>'
        )
    return "".join(cards)


def _render_pivots(pivots: List[Dict[str, Any]], level: int = 1) -> str:
    if not pivots:
        return ""
    blocks = []
    for p in pivots:
        ptarget = html.escape(str(p.get("target", "")))
        pcat = html.escape(str(p.get("category", "")))
        preason = html.escape(str(p.get("pivot_reason", "pivot")))
        la = p.get("link_assessment") or {}
        conf_lvl = la.get("confirmation_level", "indirect_intersection")
        link_pct = la.get("link_confidence_pct", 80)
        penalties = la.get("penalty_reasons") or []
        pen_html = f"<div class='empty'>Штрафы/риски: {html.escape(', '.join(penalties))}</div>" if penalties else ""
        lvl_badge = f"<span class='badge lvl-{html.escape(conf_lvl)}'>{html.escape(conf_lvl)} ({link_pct}%)</span>"
        cards = _render_tool_cards([r for r in p.get("tool_results", []) if r.get("status") in ("ok", "partial")], parent_cat=pcat)
        children = _render_pivots(p.get("pivots", []), level + 1)
        blocks.append(
            f'<details class="pivot-box" open>'
            f'<summary>Pivot Depth {level}: <strong>{pcat}:{ptarget}</strong> '
            f'<span class="reason">{preason}</span> {lvl_badge}</summary>'
            f'<div class="pivot-body">{pen_html}{cards or "<p class=empty>No live findings on pivot.</p>"}{children}</div>'
            f'</details>'
        )
    return "".join(blocks)


def write_html_report(report: Dict[str, Any], out_path: Path) -> None:
    target = html.escape(str(report.get("target", "")))
    category = html.escape(str(report.get("category", "")))
    ts = html.escape(str(report.get("generated_at_utc", "")))

    intel = report.get("intelligence_summary") or {}
    cov = intel.get("coverage") or {}
    t_brk = cov.get("tech_status_breakdown") or {}
    risks = intel.get("risk_indicators") or []
    corrob = intel.get("corroborated_facts") or []
    overlaps = intel.get("cross_target_overlaps") or []
    confirmed_conns = intel.get("confirmed_connections") or []
    homonym_hyps = intel.get("possible_homonym_hypotheses") or []
    timeline = intel.get("timeline_events") or []
    ioc_bundle = intel.get("ioc_bundle") or {}
    recs = intel.get("recommended_next_steps") or []
    graph = intel.get("knowledge_graph") or {"nodes": [], "edges": []}

    risks_html = "".join(f"<li class='risk-item'>{html.escape(str(r))}</li>" for r in risks) or "<li class='muted'>No critical risk flags triggered.</li>"
    corrob_html = "".join(
        f"<li><code>{html.escape(c['claim'])}</code> — confirmed by <b>{c['source_count']}</b> sources ({html.escape(', '.join(c['sources']))})</li>"
        for c in corrob
    ) or "<li class='muted'>No multi-tool corroborations yet.</li>"

    overlaps_html = "".join(
        f"<li><code>{html.escape(o['entity'])}</code> &larr; shared across <b>{o['target_count']}</b> targets "
        f"({html.escape(', '.join(o['shared_across_targets']))})</li>"
        for o in overlaps
    )

    conf_conn_html = "".join(
        f"<li><code>{html.escape(c['from'])}</code> &rarr; <code>{html.escape(c['to'])}</code> "
        f"<span class='badge lvl-{html.escape(c['confirmation_level'])}'>{html.escape(c['confirmation_label_ru'])} ({c['link_confidence_pct']}%)</span> "
        f"<span class='muted'>[{html.escape(c['relation'])}]</span></li>"
        for c in confirmed_conns
    ) or "<li class='muted'>Нет подтверждённых перекрёстных связей.</li>"

    hom_html = "".join(
        f"<li><code>{html.escape(c['from'])}</code> &rarr; <code>{html.escape(c['to'])}</code> "
        f"<span class='badge tech-antibot'>Риск омонима: {html.escape(c['homonym_risk'])} ({c['link_confidence_pct']}%)</span> "
        f"<span class='muted'>{html.escape(', '.join(c.get('penalty_reasons') or []))}</span></li>"
        for c in homonym_hyps
    ) or "<li class='muted'>Гипотез с высоким риском тёзки не выявлено.</li>"

    timeline_html = "".join(
        f"<tr><td class='k'>{html.escape(ev['timestamp'])}</td>"
        f"<td><span class='badge partial'>{html.escape(ev['event'])}</span></td>"
        f"<td class='v'>{html.escape(ev['entity'])}</td>"
        f"<td class='muted'>{html.escape(ev['source'])}</td></tr>"
        for ev in timeline
    )

    ioc_blocks = []
    for ik, ivals in ioc_bundle.items():
        chips = "".join(f"<code class='chip'>{html.escape(str(x))}</code>" for x in ivals[:35])
        ioc_blocks.append(f"<div class='ioc-row'><b>{html.escape(ik)} ({len(ivals)}):</b> {chips}</div>")
    ioc_html = "".join(ioc_blocks) or "<p class='muted'>No artifacts extracted.</p>"

    recs_html = "".join(f"<li>{html.escape(str(r))}</li>" for r in recs)

    sub_reports = report.get("sub_reports") or []
    all_cats: set[str] = set()
    if sub_reports:
        sections = []
        for sr in sub_reports:
            st = html.escape(str(sr.get("target", "")))
            sc = html.escape(str(sr.get("category", "")))
            all_cats.add(str(sr.get("category", "")))
            scards = _render_tool_cards(sr.get("tool_results", []), parent_cat=sc)
            spiv = _render_pivots(sr.get("pivots", []))
            sections.append(f"<section class='card target-group'><h2>Target: {sc}:{st}</h2>{scards}{spiv}</section>")
        cards_html = "".join(sections)
        pivots_section = ""
    else:
        all_cats.add(str(report.get("category", "")))
        cards_html = _render_tool_cards(report.get("tool_results", []), parent_cat=category)
        pivots_section = _render_pivots(report.get("pivots", []))

    cat_pills = "".join(
        f"<button class='pill cat-pill' data-catfilter='{html.escape(c)}'>{html.escape(c)}</button>"
        for c in sorted(c for c in all_cats if c)
    )

    site_pivots_html = "".join(
        f'<li><a href="{html.escape(u)}" target="_blank" rel="noopener">{html.escape(u)}</a></li>'
        for u in report.get("site_pivots", [])
    )

    tech_pills = " ".join(
        f"<span class='badge tech-{html.escape(k)}'>{html.escape(TECH_STATUS_RU.get(k, k))}: {v}</span>"
        for k, v in sorted(t_brk.items())
    )

    graph_json = json.dumps(graph, ensure_ascii=False).replace("</", "<\\/")
    ioc_json = json.dumps(ioc_bundle, ensure_ascii=False).replace("</", "<\\/")

    doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SeeWarrior OSINT Workbench: {target}</title>
<style>
:root{{--bg:#090d16;--panel:#111827;--panel2:#182235;--border:#263248;--text:#e5e7eb;--muted:#94a3b8;--accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444}}
*{{box-sizing:border-box}}
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);margin:0;padding:24px;line-height:1.5}}
.wrap{{max-width:1180px;margin:0 auto}}
header{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:18px}}
h1{{margin:0;font-size:1.55rem;letter-spacing:-.01em}}
.brand{{color:var(--accent);font-size:.8rem;font-weight:700;text-transform:uppercase;letter-spacing:.08em}}
.meta{{color:var(--muted);font-size:.85rem}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin-bottom:14px}}
.stat{{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:12px 14px}}
.stat .num{{font-size:1.35rem;font-weight:700;color:var(--accent)}}
.stat .lbl{{font-size:.76rem;color:var(--muted)}}
.grid2{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px;margin-bottom:14px}}
.card{{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:14px}}
.card h2,.card h3{{margin:0 0 10px;display:flex;justify-content:space-between;align-items:center;font-size:1rem;gap:8px;flex-wrap:wrap}}
.cat-tag{{font-size:.7rem;background:#1e293b;color:#94a3b8;padding:1px 6px;border-radius:4px;margin-left:6px}}
.badge{{font-size:.71rem;padding:2px 8px;border-radius:999px;background:#334155;text-transform:uppercase}}
.badge.ok,.badge.tech-found,.badge.lvl-direct_verified{{background:#14532d;color:#86efac}}
.badge.partial,.badge.lvl-indirect_intersection{{background:#1e3a5f;color:#93c5fd}}
.badge.skipped,.badge.tech-skipped,.badge.tech-timeout{{background:#422006;color:#fde047}}
.badge.error,.badge.tech-source_error{{background:#7f1d1d;color:#fca5a5}}
.badge.tech-antibot,.badge.lvl-hypothesis_homonym_risk{{background:#581c87;color:#e9d5ff}}
.badge.no_data,.badge.tech-not_found{{background:#1f2937;color:#9ca3af}}
table{{width:100%;border-collapse:collapse;font-size:.85rem}}
td{{padding:6px 8px;border-top:1px solid var(--border);vertical-align:top}}
td.k{{width:25%;color:var(--muted);font-weight:600}} td.v{{word-break:break-word;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.81rem}}
td.c{{width:10%;text-align:right;white-space:nowrap}}
.pct{{padding:2px 7px;border-radius:6px;font-size:.74rem;font-weight:700}}
.pct.hi{{background:#052e16;border:1px solid #22c55e;color:#86efac}}
.pct.mid{{background:#082f49;border:1px solid #38bdf8;color:#7dd3fc}}
.pct.lo{{background:#451a03;border:1px solid #f59e0b;color:#fcd34d}}
a{{color:var(--accent);text-decoration:none}} a:hover{{text-decoration:underline}}
.src{{font-size:.8rem;margin:2px 0 8px;color:var(--muted)}} .empty,.muted{{color:var(--muted);font-size:.85rem}}
.risk-item{{color:#fca5a5}}
.toolbar{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px;background:var(--panel);border:1px solid var(--border);padding:12px;border-radius:10px}}
.toolbar input[type=search]{{flex:1;min-width:210px;background:#0b1220;border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:8px;font-size:.9rem}}
.pill,.btn{{background:#0b1220;border:1px solid var(--border);color:var(--muted);padding:6px 11px;border-radius:999px;cursor:pointer;font-size:.78rem}}
.pill.active{{background:var(--accent);color:#090d16;border-color:var(--accent);font-weight:700}}
.btn:hover{{border-color:var(--accent);color:var(--text)}}
#graph-wrap{{background:#060911;border:1px solid var(--border);border-radius:10px;overflow:hidden;position:relative}}
svg#kg{{width:100%;height:420px;display:block;cursor:grab}}
.graph-controls{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}}
#node-inspector{{background:#0b1220;border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-top:10px;font-size:.84rem;display:none}}
.pivot-box{{background:var(--panel2);border:1px solid var(--border);border-radius:10px;padding:12px 14px;margin-bottom:12px}}
.pivot-box summary{{cursor:pointer;font-size:.95rem}}
.reason{{font-size:.78rem;color:var(--accent);margin-left:8px}}
.pivot-body{{margin-top:10px}}
ul{{margin:6px 0 0 18px;padding:0}} li{{margin-bottom:5px;font-size:.87rem}}
.tech-strip{{margin-bottom:14px;display:flex;flex-wrap:wrap;gap:6px}}
.chip{{display:inline-block;background:#0b1220;border:1px solid var(--border);padding:2px 7px;border-radius:6px;margin:2px 4px 2px 0;font-size:.79rem}}
.ioc-row{{margin-bottom:8px;font-size:.85rem}}
</style></head><body><div class="wrap">
<header>
  <div>
    <div class="brand">SeeWarrior OSINT Analyst Workbench</div>
    <h1>Dossier: {target} <span class="badge ok">{category}</span></h1>
  </div>
  <div class="meta">Generated UTC: {ts}</div>
</header>

<div class="stats">
  <div class="stat"><div class="num">{cov.get('primary_tools_succeeded', 0)}/{cov.get('primary_tools_total', len(report.get('tool_results', [])))}</div><div class="lbl">Tools Succeeded</div></div>
  <div class="stat"><div class="num">{cov.get('total_graph_nodes', 0)}</div><div class="lbl">Graph Entities</div></div>
  <div class="stat"><div class="num">{len(confirmed_conns)}</div><div class="lbl">Confirmed Links</div></div>
  <div class="stat"><div class="num">{len(homonym_hyps)}</div><div class="lbl">Homonym Hypotheses</div></div>
  <div class="stat"><div class="num">{len(timeline)}</div><div class="lbl">Timeline Events</div></div>
  <div class="stat"><div class="num">{len(risks)}</div><div class="lbl">Risk Signals</div></div>
</div>

{f'<div class="tech-strip">{tech_pills}</div>' if tech_pills else ''}

{f'<section class="card"><h2>Cross-Target Overlaps (Общие сущности между целями)</h2><ul>{overlaps_html}</ul></section>' if overlaps_html else ''}

<div class="grid2">
  <section class="card"><h2>Подтверждённые пересечения</h2><ul>{conf_conn_html}</ul></section>
  <section class="card"><h2>Гипотезы / риск омонима (проверить глазами)</h2><ul>{hom_html}</ul></section>
</div>

<div class="grid2">
  <section class="card"><h2>Risk &amp; Threat Signals</h2><ul>{risks_html}</ul></section>
  <section class="card"><h2>Corroborated Multi-Tool Facts</h2><ul>{corrob_html}</ul></section>
</div>

{f'<section class="card"><h2>Recommended Next Steps</h2><ul>{recs_html}</ul></section>' if recs_html else ''}

<section class="card">
  <h2>Extracted Artifacts &amp; IoCs <button class="btn" id="copy-iocs">Copy All IoCs (JSON)</button></h2>
  {ioc_html}
</section>

{f'<details class="card"><summary><b>Chronological OSINT Timeline ({len(timeline)} events)</b></summary><table>{timeline_html}</table></details>' if timeline_html else ''}

<section class="card">
  <h2>Interactive Entity Knowledge Graph</h2>
  <div class="graph-controls">
    <label class="muted"><input type="checkbox" id="toggle-hyp" checked> Show Homonym Hypotheses</label>
    <button class="btn" id="reset-graph">Reset View</button>
    <span class="muted">Click any node to inspect &amp; highlight neighbors; drag nodes to rearrange.</span>
  </div>
  <div id="graph-wrap"><svg id="kg" viewBox="0 0 960 420"></svg></div>
  <div id="node-inspector"></div>
</section>

<div class="toolbar">
  <input id="search" type="search" placeholder="Search tools, keys, values, or URLs...">
  <label class="muted" style="font-size:.8rem">Min %: <input id="min-conf" type="range" min="0" max="95" step="5" value="0"> <span id="conf-val">0%</span></label>
  <label class="muted" style="font-size:.8rem"><input type="checkbox" id="only-found"> Hide empty</label>
  <button class="pill active" data-filter="all">All</button>
  <button class="pill" data-filter="found">Найдено</button>
  <button class="pill" data-filter="not_found">Не найдено</button>
  <button class="pill" data-filter="antibot">Антибот</button>
  <button class="pill" data-filter="timeout">Таймаут</button>
  <button class="pill" data-filter="source_error">Ошибка</button>
  {cat_pills}
</div>

<div id="cards">{cards_html}</div>

{f'<section class="card"><h2>Automated Multi-Hop Pivots</h2>{pivots_section}</section>' if pivots_section else ''}
{f'<section class="card"><h2>Curated OSINT Pivot URLs</h2><ul>{site_pivots_html}</ul></section>' if site_pivots_html else ''}
</div>

<script>
const GRAPH = {graph_json};
const IOC_BUNDLE = {ioc_json};

document.getElementById("copy-iocs")?.addEventListener("click", async () => {{
  try {{
    await navigator.clipboard.writeText(JSON.stringify(IOC_BUNDLE, null, 2));
    document.getElementById("copy-iocs").textContent = "Copied!";
    setTimeout(() => document.getElementById("copy-iocs").textContent = "Copy All IoCs (JSON)", 1800);
  }} catch (e) {{}}
}});

(function initGraph() {{
  const svg = document.getElementById("kg");
  const insp = document.getElementById("node-inspector");
  if (!svg || !GRAPH.nodes || !GRAPH.nodes.length) return;
  const W = 960, H = 420, cx = W/2, cy = H/2;
  const nodes = GRAPH.nodes.slice(0, 64);
  const idxMap = Object.fromEntries(nodes.map((n, i) => [n.id, i]));
  const colors = {{ip:"#38bdf8",domain:"#a78bfa",email:"#f472b6",username:"#34d399",social:"#fbbf24",crypto:"#fb923c",cve:"#ef4444",gps:"#22d3ee",platform:"#64748b",person:"#e879f9",company:"#60a5fa",file:"#94a3b8",hash:"#f87171"}};
  const pos = nodes.map((n, i) => {{
    if (i === 0) return {{x: cx, y: cy}};
    const ring = i <= 16 ? 115 : 180;
    const ang = (2 * Math.PI * i) / Math.max(1, nodes.length - 1);
    return {{x: cx + Math.cos(ang) * (ring * 1.9), y: cy + Math.sin(ang) * (ring * 0.92)}};
  }});

  const ns = "http://www.w3.org/2000/svg";
  const edgeEls = [];
  const nodeEls = [];

  function draw() {{
    svg.innerHTML = "";
    edgeEls.length = 0; nodeEls.length = 0;
    const showHyp = document.getElementById("toggle-hyp").checked;
    (GRAPH.edges || []).forEach(e => {{
      const s = idxMap[e.source], t = idxMap[e.target];
      if (s === undefined || t === undefined) return;
      const isHyp = e.confirmation_level === "hypothesis_homonym_risk";
      if (isHyp && !showHyp) return;
      const line = document.createElementNS(ns, "line");
      line.setAttribute("x1", pos[s].x); line.setAttribute("y1", pos[s].y);
      line.setAttribute("x2", pos[t].x); line.setAttribute("y2", pos[t].y);
      line.setAttribute("stroke", isHyp ? "#7e22ce" : "#334155");
      if (isHyp) line.setAttribute("stroke-dasharray", "4 3");
      line.setAttribute("stroke-width", isHyp ? "1.1" : "1.5");
      line.dataset.src = e.source; line.dataset.dst = e.target;
      svg.appendChild(line);
      edgeEls.push(line);
    }});

    nodes.forEach((n, i) => {{
      const g = document.createElementNS(ns, "g");
      g.style.cursor = "pointer";
      const c = document.createElementNS(ns, "circle");
      c.setAttribute("cx", pos[i].x); c.setAttribute("cy", pos[i].y);
      c.setAttribute("r", i === 0 ? 11 : 7);
      c.setAttribute("fill", colors[n.category] || "#38bdf8");
      c.setAttribute("stroke", n.confirmation_level === "hypothesis_homonym_risk" ? "#a855f7" : "#090d16");
      c.setAttribute("stroke-width", "2");
      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", pos[i].x + 10); lbl.setAttribute("y", pos[i].y + 4);
      lbl.setAttribute("fill", "#cbd5e1"); lbl.setAttribute("font-size", "10");
      lbl.textContent = String(n.label || n.value).slice(0, 26);

      g.addEventListener("click", () => {{
        const neighbors = new Set([n.id]);
        const rels = [];
        (GRAPH.edges || []).forEach(e => {{
          if (e.source === n.id) {{ neighbors.add(e.target); rels.push(`-> ${{e.relation}} -> ${{e.target}}`); }}
          if (e.target === n.id) {{ neighbors.add(e.source); rels.push(`<- ${{e.relation}} <- ${{e.source}}`); }}
        }});
        edgeEls.forEach(el => {{
          const hit = el.dataset.src === n.id || el.dataset.dst === n.id;
          el.setAttribute("stroke-opacity", hit ? "1" : "0.15");
          if (hit) el.setAttribute("stroke", "#38bdf8");
        }});
        insp.style.display = "block";
        insp.innerHTML = `<b>${{n.category}}: ${{n.value}}</b> | Confidence: <b>${{n.confidence}}%</b> | Confirmation: <code>${{n.confirmation_level}}</code>` +
          (rels.length ? `<br><span class="muted">Connections: ${{rels.slice(0,8).join(" | ")}}</span>` : "");
      }});

      let dragging = false;
      g.addEventListener("mousedown", (ev) => {{ dragging = true; ev.stopPropagation(); }});
      window.addEventListener("mousemove", (ev) => {{
        if (!dragging) return;
        const rect = svg.getBoundingClientRect();
        pos[i].x = Math.max(20, Math.min(W - 20, ((ev.clientX - rect.left) / rect.width) * W));
        pos[i].y = Math.max(20, Math.min(H - 20, ((ev.clientY - rect.top) / rect.height) * H));
        c.setAttribute("cx", pos[i].x); c.setAttribute("cy", pos[i].y);
        lbl.setAttribute("x", pos[i].x + 10); lbl.setAttribute("y", pos[i].y + 4);
        edgeEls.forEach(el => {{
          if (el.dataset.src === n.id) {{ el.setAttribute("x1", pos[i].x); el.setAttribute("y1", pos[i].y); }}
          if (el.dataset.dst === n.id) {{ el.setAttribute("x2", pos[i].x); el.setAttribute("y2", pos[i].y); }}
        }});
      }});
      window.addEventListener("mouseup", () => {{ dragging = false; }});

      g.appendChild(c); g.appendChild(lbl); svg.appendChild(g);
      nodeEls.push(g);
    }});
  }}
  draw();
  document.getElementById("toggle-hyp").addEventListener("change", draw);
  document.getElementById("reset-graph").addEventListener("click", () => {{ insp.style.display = "none"; draw(); }});
}})();

let activeTech = "all";
let activeCat = "all";
const searchEl = document.getElementById("search");
const minConfEl = document.getElementById("min-conf");
const onlyFoundEl = document.getElementById("only-found");

function applyFilter() {{
  const q = (searchEl.value || "").toLowerCase();
  const minC = parseInt(minConfEl.value || "0", 10);
  const onlyFound = onlyFoundEl.checked;
  document.getElementById("conf-val").textContent = minC + "%";

  document.querySelectorAll(".tool-card").forEach(el => {{
    const ts = el.dataset.tech;
    const cat = el.dataset.cat;
    const maxC = parseInt(el.dataset.maxconf || "0", 10);
    const txt = el.textContent.toLowerCase();
    const okTech = activeTech === "all" || ts === activeTech;
    const okCat = activeCat === "all" || cat === activeCat;
    const okConf = minC === 0 || maxC >= minC;
    const okFound = !onlyFound || ts === "found";
    const okText = !q || txt.includes(q);
    el.style.display = (okTech && okCat && okConf && okFound && okText) ? "" : "none";
    el.querySelectorAll("tr[data-conf]").forEach(row => {{
      row.style.display = parseInt(row.dataset.conf || "0", 10) >= minC ? "" : "none";
    }});
  }});
}}
searchEl.addEventListener("input", applyFilter);
minConfEl.addEventListener("input", applyFilter);
onlyFoundEl.addEventListener("change", applyFilter);
document.querySelectorAll(".pill[data-filter]").forEach(btn => btn.addEventListener("click", () => {{
  document.querySelectorAll(".pill[data-filter]").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  activeTech = btn.dataset.filter;
  applyFilter();
}}));
document.querySelectorAll(".cat-pill").forEach(btn => btn.addEventListener("click", () => {{
  const same = btn.classList.contains("active");
  document.querySelectorAll(".cat-pill").forEach(b => b.classList.remove("active"));
  if (same) {{ activeCat = "all"; }} else {{ btn.classList.add("active"); activeCat = btn.dataset.catfilter; }}
  applyFilter();
}}));
</script></body></html>"""
    out_path.write_text(doc, encoding="utf-8")
