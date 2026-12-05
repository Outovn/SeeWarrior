import argparse
import importlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, Set

from core.confidence import TECH_STATUS_RU
from core.http_client import get_api_key
from core.orchestrator import OSINTOrchestrator
from telegram.report_bot import ensure_bot_credentials, send_report_to_owner
from telegram.userbot import ensure_userbot_credentials
from tools.base import ToolRegistry

ROOT = Path(__file__).resolve().parent


def _cmd_list_tools() -> None:
    tools_dir = ROOT / "tools"
    cats = sorted(d.name for d in tools_dir.iterdir() if d.is_dir() and not d.name.startswith("_"))
    total = 0
    print("=== SeeWarrior Registered OSINT Plugins ===")
    for cat in cats:
        items = ToolRegistry.discover(cat)
        total += len(items)
        print(f"\n[{cat.upper()}] ({len(items)} tools)")
        for t in sorted(items, key=lambda x: x.name):
            net = "NET" if t.requires_network else "LOCAL"
            print(f"  - {t.name:<34} [{net}] {t.description}")
    print(f"\nTotal: {len(cats)} categories, {total} plugins.")


def _cmd_doctor() -> None:
    print("=== SeeWarrior Environment & Diagnostics ===")
    print(f"Python: {sys.version.split()[0]}")
    for mod in ("requests", "telethon", "telegram", "phonenumbers", "PIL", "Crypto"):
        try:
            importlib.import_module(mod)
            status = "INSTALLED"
        except ImportError:
            status = "optional (not installed)"
        print(f"  Package {mod:<14}: {status}")

    cfg = json.loads((ROOT / "config" / "settings.json").read_text(encoding="utf-8"))
    print("\nOptional API Keys (env or config/settings.json):")
    for k in (cfg.get("api_keys") or {}):
        val = get_api_key(cfg, k)
        print(f"  {k:<20}: {'CONFIGURED' if val else 'not set (free-tier fallback active)'}")

    tg = cfg.get("telegram") or {}
    bot_ok = bool(os.getenv("TELEGRAM_BOT_TOKEN") or tg.get("bot_token"))
    ub_ok = bool(tg.get("api_id") and tg.get("api_hash"))
    print(f"\nTelegram Reporting Bot: {'READY' if bot_ok else 'not configured'}")
    print(f"Telegram Userbot:       {'READY' if ub_ok else 'not configured'}")


def _print_analyst_brief(
    bundle: Dict[str, Any],
    only_found: bool = False,
    min_confidence: int = 0,
) -> None:
    rep = bundle["unified_report"]
    intel = rep.get("intelligence_summary") or {}
    cov = intel.get("coverage") or {}
    t_brk = cov.get("tech_status_breakdown") or {}

    print("\n" + "=" * 72)
    print(f"SeeWarrior OSINT Brief | Target: {rep['target']}")
    print(f"Tools OK: {cov.get('primary_tools_succeeded', 0)}/{cov.get('primary_tools_total', 0)} | "
          f"Graph: {cov.get('total_graph_nodes', 0)} nodes / {cov.get('total_graph_edges', 0)} edges")
    if t_brk:
        print("Statuses: " + ", ".join(f"{TECH_STATUS_RU.get(k, k)}={v}" for k, v in sorted(t_brk.items())))
    print("=" * 72)

    overlaps = intel.get("cross_target_overlaps") or []
    if overlaps:
        print("\n[CROSS-TARGET OVERLAPS]")
        for o in overlaps[:10]:
            print(f"  * {o['entity']} <-> shared by {o['target_count']} targets: {', '.join(o['shared_across_targets'])}")

    risks = intel.get("risk_indicators") or []
    if risks:
        print("\n[RISK INDICATORS]")
        for r in risks[:10]:
            print(f"  ! {r}")

    conns = intel.get("confirmed_connections") or []
    if conns:
        print(f"\n[CONFIRMED CONNECTIONS] ({len(conns)})")
        for c in conns[:12]:
            print(f"  + {c['from']} -> {c['to']} ({c['link_confidence_pct']}% | {c['relation']})")

    hyps = intel.get("possible_homonym_hypotheses") or []
    if hyps:
        print(f"\n[HOMONYM HYPOTHESES - VERIFY MANUALLY] ({len(hyps)})")
        for c in hyps[:8]:
            print(f"  ? {c['from']} -> {c['to']} ({c['link_confidence_pct']}% | {', '.join(c.get('penalty_reasons') or [])})")

    timeline = intel.get("timeline_events") or []
    if timeline:
        print(f"\n[TIMELINE] ({len(timeline)} events, showing up to 8)")
        for ev in timeline[:8]:
            print(f"  {ev['timestamp']}  [{ev['event']}]  {ev['entity']} ({ev['source']})")

    print(f"\n[FINDINGS] (filter: only_found={only_found}, min_confidence={min_confidence}%)")
    for sr in rep.get("sub_reports") or [rep]:
        for tr in sr.get("tool_results") or []:
            t_st = tr.get("tech_status") or "not_found"
            if only_found and t_st != "found":
                continue
            data = tr.get("data") or {}
            conf = tr.get("confidence_pct") or {}
            filtered_items = [
                (k, v, conf.get(k, 0))
                for k, v in data.items()
                if v not in (None, "", [], {}) and int(conf.get(k, 0) or 0) >= min_confidence
            ]
            if only_found and not filtered_items:
                continue
            print(f"  [{TECH_STATUS_RU.get(t_st, t_st)}] {tr['tool_name']} ({sr.get('target', '')})")
            for k, v, pct in filtered_items[:8]:
                vs = str(v)
                if len(vs) > 120:
                    vs = vs[:117] + "..."
                print(f"      {k}: {vs} ({pct}%)")

    print("\n[OUTPUT BUNDLE]")
    print(f"  Folder:    {bundle['run_dir']}")
    print(f"  HTML:      {bundle['unified_html'].name}")
    print(f"  Markdown:  {bundle['unified_md'].name}")
    print(f"  Obsidian:  {bundle['unified_zip'].name}")
    print(f"  GraphML:   {bundle['graphml'].name}")
    print(f"  CSV/IoCs:  {bundle['entities_csv'].name}, {bundle['edges_csv'].name}, {bundle['iocs_txt'].name}")


def run_wizard(offline: bool = False) -> None:
    print("=== SeeWarrior OSINT Suite | Created by @outovn ===")
    use_bot = input("Connect Telegram Reporting Bot now? [y/N]: ").strip().lower() == "y"
    if use_bot:
        ensure_bot_credentials(interactive=True)
    else:
        print("[Wizard] Skipping Reporting Bot. Reports will be saved locally in reports/<N>/.")

    use_ub = input("Connect Telegram Userbot (for OFEosint / OFEosint/36)? [y/N]: ").strip().lower() == "y"
    if use_ub:
        ensure_userbot_credentials(interactive=True)
    else:
        print("[Wizard] Skipping Userbot.")

    print("\nPaste target block, then press Ctrl+D (or Ctrl+Z on Windows):")
    raw_block = sys.stdin.read()
    if not raw_block.strip():
        print("[Wizard] No targets provided. Exiting.")
        return

    orch = OSINTOrchestrator(offline=offline)
    reports = orch.investigate_batch(raw_block, pivot=True, max_depth=2)
    bundle = orch.save_unified_batch(reports)
    _print_analyst_brief(bundle, only_found=True, min_confidence=50)
    if use_bot:
        send_report_to_owner("Unified OSINT Dossier", file_path=bundle["unified_html"])
        send_report_to_owner("Unified Obsidian Graph Vault", file_path=bundle["unified_zip"])


def main() -> None:
    parser = argparse.ArgumentParser(description="SeeWarrior Pro OSINT Agent Suite")
    parser.add_argument("--target", help="Single target (IP, phone, username, domain, email, crypto, file, person)")
    parser.add_argument("--batch-file", help="Path to multi-line target file")
    parser.add_argument("--wizard", action="store_true", help="Interactive onboarding + batch input")
    parser.add_argument("--list-tools", action="store_true", help="List all registered categories and OSINT plugins")
    parser.add_argument("--doctor", action="store_true", help="Check installed packages, API keys & Telegram config")
    parser.add_argument(
        "--type",
        choices=["ip", "username", "number", "domain", "email", "social", "person", "crypto", "file", "mac", "hash", "url", "asn", "cve", "company", "bin", "gps", "vin", "flight", "vessel"],
        default=None,
    )
    parser.add_argument("--pivot", action="store_true", help="Automatically pivot on discovered entities")
    parser.add_argument("--depth", type=int, default=2, help="Recursive pivot depth when --pivot is set (default: 2)")
    parser.add_argument("--include-tools", help="Comma-separated tool names to run exclusively")
    parser.add_argument("--exclude-tools", help="Comma-separated tool names to skip")
    parser.add_argument("--only-found", action="store_true", help="Display only tools that found data")
    parser.add_argument("--min-confidence", type=int, default=0, help="Minimum confidence %% filter for console brief")
    parser.add_argument("--format", choices=["analyst", "json"], default="analyst", help="Console output format")
    parser.add_argument("--offline", action="store_true", help="Skip live HTTP/DNS calls")
    parser.add_argument("--notify", action="store_true", help="Send report to configured Telegram owner")
    args = parser.parse_args()

    if args.list_tools:
        _cmd_list_tools()
        return
    if args.doctor:
        _cmd_doctor()
        return
    if args.wizard:
        run_wizard(offline=args.offline)
        return

    inc: Set[str] | None = {s.strip() for s in args.include_tools.split(",") if s.strip()} if args.include_tools else None
    exc: Set[str] | None = {s.strip() for s in args.exclude_tools.split(",") if s.strip()} if args.exclude_tools else None

    orch = OSINTOrchestrator(offline=args.offline)
    if args.batch_file:
        raw_text = Path(args.batch_file).read_text(encoding="utf-8")
        reports = orch.investigate_batch(
            raw_text, pivot=args.pivot, max_depth=args.depth, include_tools=inc, exclude_tools=exc
        )
        bundle = orch.save_unified_batch(reports)
        if args.format == "json":
            print(json.dumps(bundle["unified_report"], indent=2, ensure_ascii=False))
        else:
            _print_analyst_brief(bundle, only_found=args.only_found, min_confidence=args.min_confidence)
        if args.notify:
            send_report_to_owner("Unified OSINT Dossier", file_path=bundle["unified_html"])
            send_report_to_owner("Unified Obsidian Graph Vault", file_path=bundle["unified_zip"])
        return

    if not args.target:
        parser.error("Provide --target, --batch-file, --wizard, --list-tools, or --doctor.")

    report = orch.investigate(
        args.target, category=args.type, pivot=args.pivot, max_depth=args.depth, include_tools=inc, exclude_tools=exc
    )
    bundle = orch.save_unified_batch([report])
    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print_analyst_brief(bundle, only_found=args.only_found, min_confidence=args.min_confidence)
    if args.notify:
        send_report_to_owner(f"OSINT Report for {report['target']} ({report['category']})", file_path=bundle["unified_html"])
        send_report_to_owner(f"Obsidian Graph Vault: {report['target']}", file_path=bundle["unified_zip"])


if __name__ == "__main__":
    main()
