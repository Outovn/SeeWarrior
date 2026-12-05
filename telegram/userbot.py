"""SeeWarrior Telegram Userbot & Interactive Callback Bridge (Telethon).
Monitors OFEosint / OFEosint/36, normalizes '@' bot handles, and exposes
read_state(), send_text(), and click_button() for AI agents."""

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from core.sanitizer import sanitize_external_text

ROOT = Path(__file__).resolve().parent.parent
SETTINGS_PATH = ROOT / "config" / "settings.json"
INSTRUCTIONS_PATH = ROOT / "config" / "bot_instructions.json"


def extract_bot_handles(post_text: str) -> List[str]:
    candidates = re.findall(r"@?([A-Za-z0-9_]{4,32}bot)\b", post_text, flags=re.IGNORECASE)
    seen = set()
    normalized: List[str] = []
    for name in candidates:
        handle = f"@{name.lstrip('@')}"
        if handle.lower() not in seen:
            seen.add(handle.lower())
            normalized.append(handle)
    return normalized


def load_bot_instruction(handle: str) -> Dict[str, Any]:
    data = json.loads(INSTRUCTIONS_PATH.read_text(encoding="utf-8"))
    return data.get(handle.lstrip("@"), data.get("default", {}))


def ensure_userbot_credentials(interactive: bool = True) -> tuple[str, str]:
    settings = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    tg = settings.setdefault("telegram", {})
    api_id = str(tg.get("api_id", "")).strip()
    api_hash = str(tg.get("api_hash", "")).strip()
    if (not api_id or not api_hash) and interactive:
        api_id = input("Enter Telegram api_id (from my.telegram.org): ").strip()
        api_hash = input("Enter Telegram api_hash: ").strip()
        if api_id and api_hash:
            tg["api_id"] = api_id
            tg["api_hash"] = api_hash
            SETTINGS_PATH.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    return api_id, api_hash


class UserbotAgentBridge:
    """Interactive Telethon bridge letting an AI agent read bot messages,
    inspect inline keyboard buttons, send text, and click callback buttons."""

    def __init__(self, api_id: int, api_hash: str, session_name: str = "osint_userbot") -> None:
        from telethon import TelegramClient
        self.client = TelegramClient(session_name, int(api_id), api_hash)

    async def __aenter__(self) -> "UserbotAgentBridge":
        await self.client.start()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.client.disconnect()

    @staticmethod
    def _serialize_message(msg: Any) -> Dict[str, Any]:
        buttons: List[Dict[str, Any]] = []
        if getattr(msg, "buttons", None):
            for r_idx, row in enumerate(msg.buttons):
                for c_idx, btn in enumerate(row):
                    buttons.append({
                        "row": r_idx,
                        "col": c_idx,
                        "text": sanitize_external_text(getattr(btn, "text", "") or "", 120),
                        "has_callback": bool(getattr(btn, "data", None)),
                        "url": getattr(btn, "url", None),
                    })
        return {
            "id": msg.id,
            "text": sanitize_external_text(getattr(msg, "text", "") or ""),
            "buttons": buttons,
        }

    async def read_state(self, chat: str, limit: int = 5) -> List[Dict[str, Any]]:
        """Return recent sanitized messages and inline buttons from a bot chat."""
        msgs = await self.client.get_messages(chat, limit=limit)
        return [self._serialize_message(m) for m in msgs]

    async def send_text(self, chat: str, text: str, wait_seconds: float = 3.0) -> List[Dict[str, Any]]:
        """Send a text message or command to a bot and return updated sanitized state."""
        await self.client.send_message(chat, text)
        await asyncio.sleep(wait_seconds)
        return await self.read_state(chat, limit=5)

    async def click_button(
        self,
        chat: str,
        msg_id: int,
        button_text: Optional[str] = None,
        row: Optional[int] = None,
        col: Optional[int] = None,
        wait_seconds: float = 3.0,
    ) -> Dict[str, Any]:
        """Click an inline callback button by text or (row, col) and return sanitized result."""
        msg = await self.client.get_messages(chat, ids=msg_id)
        if not msg:
            return {"status": "error", "error": f"Message {msg_id} not found"}

        if button_text is not None:
            callback_res = await msg.click(text=button_text)
        elif row is not None and col is not None:
            callback_res = await msg.click(row, col)
        else:
            callback_res = await msg.click(0, 0)

        await asyncio.sleep(wait_seconds)
        updated_state = await self.read_state(chat, limit=3)
        return {
            "status": "ok",
            "callback_alert": sanitize_external_text(str(getattr(callback_res, "message", "") or "")),
            "recent_messages": updated_state,
        }


async def monitor_and_query(target_query: str = "") -> None:
    settings = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    tg = settings["telegram"]
    api_id, api_hash = tg.get("api_id"), tg.get("api_hash")
    if not api_id or not api_hash:
        print("[SeeWarrior Userbot] Set 'api_id' and 'api_hash' in config/settings.json first.")
        return

    async with UserbotAgentBridge(int(api_id), api_hash, tg.get("session_name", "osint_userbot")) as bridge:
        priority_post = tg.get("priority_post", "https://t.me/OFEosint/36")
        post_id = int(priority_post.rstrip("/").split("/")[-1])
        entity = await bridge.client.get_entity(tg.get("target_channel", "https://t.me/OFEosint"))
        msg = await bridge.client.get_messages(entity, ids=post_id)

        if msg and msg.text:
            bots = extract_bot_handles(sanitize_external_text(msg.text))
            print(f"[SeeWarrior Userbot] Discovered bots in {priority_post}: {bots}")
            if target_query:
                for bot_handle in bots:
                    instr = load_bot_instruction(bot_handle)
                    if not instr.get("enabled", True):
                        continue
                    await bridge.send_text(bot_handle, instr.get("start_command", "/start"), wait_seconds=1.5)
                    cmd = instr.get("query_template", "{target}").format(target=target_query)
                    state = await bridge.send_text(bot_handle, cmd, wait_seconds=instr.get("wait_seconds", 4))
                    print(json.dumps({"bot": bot_handle, "state": state}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    ensure_userbot_credentials(interactive=True)
    asyncio.run(monitor_and_query())
