import asyncio
import json
import os
from pathlib import Path
import threading
import uuid
from typing import List, Optional

from core.input_parser import parse_target_block
from core.job_tracker import JobTracker
from core.orchestrator import OSINTOrchestrator, detect_target_type
from tools.base import ToolRegistry

SETTINGS_PATH = Path(__file__).resolve().parent.parent / "config" / "settings.json"
TRACKER = JobTracker()


def load_settings() -> dict:
    return json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))


def save_settings(settings: dict) -> None:
    SETTINGS_PATH.write_text(json.dumps(settings, indent=2), encoding="utf-8")


def ensure_bot_credentials(interactive: bool = True) -> tuple[str, str]:
    settings = load_settings()
    tg = settings.setdefault("telegram", {})
    token = os.getenv("TELEGRAM_BOT_TOKEN") or tg.get("bot_token", "").strip()
    owner_id = os.getenv("TELEGRAM_OWNER_CHAT_ID") or tg.get("owner_chat_id", "").strip()

    if not token and interactive:
        print("[ReportBot] No Telegram bot token found.")
        token = input("Enter your Telegram Bot Token (from @BotFather): ").strip()
        if token:
            tg["bot_token"] = token
            save_settings(settings)

    if not owner_id and interactive:
        print("[ReportBot] No Owner Chat ID found (required by rules.md).")
        owner_id = input("Enter your numeric Telegram Owner Chat ID: ").strip()
        if owner_id:
            tg["owner_chat_id"] = owner_id
            save_settings(settings)

    return token, owner_id


def send_report_to_owner(message_text: str, file_path: Optional[Path] = None) -> bool:
    token, owner_id = ensure_bot_credentials(interactive=False)
    if not token or not owner_id:
        return False
    try:
        import requests
    except ImportError:
        return False

    base_url = f"https://api.telegram.org/bot{token}"
    resp = requests.post(
        f"{base_url}/sendMessage",
        json={"chat_id": owner_id, "text": message_text[:4096]},
        timeout=15,
    )
    if file_path and file_path.exists():
        with file_path.open("rb") as f:
            requests.post(
                f"{base_url}/sendDocument",
                data={"chat_id": owner_id},
                files={"document": f},
                timeout=30,
            )
    return resp.status_code == 200


def _collect_pending_labels(raw_text: str) -> List[str]:
    labels: List[str] = []
    for task in parse_target_block(raw_text):
        cat = task["category"] or detect_target_type(task["target"])
        for tool in ToolRegistry.discover(cat):
            labels.append(f"{cat}:{tool.name} ({task['target']})")
    return labels


def start_bot_server() -> None:
    token, owner_id = ensure_bot_credentials(interactive=True)
    if not token or not owner_id:
        print("[ReportBot] Missing token or owner_chat_id. Exiting.")
        return

    from telegram import Update
    from telegram.ext import ApplicationBuilder, CommandHandler, ContextTypes, MessageHandler, filters

    def is_owner(update: Update) -> bool:
        return str(update.effective_chat.id) == str(owner_id)

    async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not is_owner(update):
            return
        await update.message.reply_text(
            "SeeWarrior OSINT Bot ready.\n"
            "Send any known target details (Number, Telegram, TikTok, IP, Domain, Email, Crypto, Person, Company).\n"
            "Commands:\n"
            "  /see — live progress & found items\n"
            "  /last — resend latest unified HTML, Obsidian .zip & GraphML/IoCs\n"
            "  /help — supported labels & filters"
        )

    async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not is_owner(update):
            return
        await update.message.reply_text(
            "Supported multi-line labels:\n"
            "Number / Номер, Email / Почта, Domain / Домен, IP, Username / Ник, "
            "Person / ФИО, Company / Компания, Crypto / Кошелек, Telegram / TG, TikTok, Instagram, VK, YouTube, GPS, VIN, CVE, ASN, Hash, URL."
        )

    async def cmd_last(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not is_owner(update):
            return
        reports_root = Path(__file__).resolve().parent.parent / "reports"
        nums = sorted([int(p.name) for p in reports_root.iterdir() if p.is_dir() and p.name.isdigit()]) if reports_root.exists() else []
        if not nums:
            await update.message.reply_text("No saved run folders in reports/ yet.")
            return
        latest_dir = reports_root / str(nums[-1])
        await update.message.reply_text(f"Latest Run Folder: reports/{nums[-1]}/")
        for fname in ("unified_dossier.html", "unified_obsidian_vault.zip", "unified_graph.graphml", "iocs.txt"):
            fpath = latest_dir / fname
            if fpath.exists():
                with fpath.open("rb") as f:
                    await context.bot.send_document(chat_id=owner_id, document=f, filename=fpath.name)

    async def cmd_see(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not is_owner(update):
            return
        await update.message.reply_text(TRACKER.format_see_summary())

    async def handle_targets(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not is_owner(update) or not update.message or not update.message.text:
            return

        raw_text = update.message.text
        job_id = uuid.uuid4().hex[:8]
        pending = _collect_pending_labels(raw_text)
        TRACKER.create_job(job_id, raw_text, pending)
        await update.message.reply_text(
            f"Investigation started (Job #{job_id}, {len(pending)} checks queued).\n"
            f"Send /see anytime to view live progress."
        )

        loop = asyncio.get_running_loop()

        def worker() -> None:
            orch = OSINTOrchestrator(offline=False)
            reports = orch.investigate_batch(
                raw_text,
                pivot=True,
                on_tool_done=lambda lbl, res: TRACKER.mark_tool_done(job_id, lbl, res),
            )
            bundle = orch.save_unified_batch(reports)
            saved_paths: List[Path] = [
                bundle["unified_md"],
                bundle["unified_html"],
                bundle["unified_zip"],
            ]
            for ind in bundle["individual"]:
                saved_paths.extend([ind["html"], ind["zip"]])
            TRACKER.finish_job(job_id, [str(p) for p in saved_paths])

            summary = TRACKER.format_see_summary(job_id)
            asyncio.run_coroutine_threadsafe(
                context.bot.send_message(chat_id=owner_id, text=summary),
                loop,
            )
            # Send unified HTML + unified Obsidian vault first, plus individual files if multiple targets
            to_send: List[Path] = [bundle["unified_html"], bundle["unified_zip"]]
            if len(bundle["individual"]) > 1:
                for ind in bundle["individual"]:
                    to_send.extend([ind["html"], ind["zip"]])
            for p in to_send:
                if p.exists():
                    with p.open("rb") as f:
                        asyncio.run_coroutine_threadsafe(
                            context.bot.send_document(chat_id=owner_id, document=f, filename=p.name),
                            loop,
                        )

        threading.Thread(target=worker, daemon=True).start()

    app = ApplicationBuilder().token(token).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("last", cmd_last))
    app.add_handler(CommandHandler("see", cmd_see))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_targets))
    print("[ReportBot] Listening for owner commands (/start, /see, targets)...")
    app.run_polling()


if __name__ == "__main__":
    start_bot_server()
