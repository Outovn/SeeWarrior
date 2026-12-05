# SeeWarrior AI Agent Bootstrap & Workflow
**Tool Name:** SeeWarrior
**Creator:** @outovn

When the user points you to this file (`AGENT_BOOTSTRAP.md`), follow this exact sequence:

## Phase 0: Mandatory First Message Banner
In your **very first message** upon loading this instruction, you MUST greet the user with:
> **SeeWarrior OSINT Suite** | Created by **@outovn**

## Phase 1: Security & Configuration Check
1. Read `rules.md` completely and enforce all rules for the entire session.
2. Check `config/settings.json` for existing Telegram credentials.

## Phase 2: Optional Telegram Onboarding (Respect User Choice)
Ask the user **in order** (if the user declines either one, proceed cleanly without it):
1. **Reporting Bot Setup (Interactive Bot Mode):**
   - Ask: *"Would you like to connect the SeeWarrior Telegram Reporting Bot so you can send targets directly in Telegram, check progress with `/see`, and receive reports there? (Yes/No)"*
   - If **Yes**: Ask for `TELEGRAM_BOT_TOKEN` and `OWNER_CHAT_ID` (or run `python3 -m telegram.report_bot`), then start the bot listener.
   - If **No**: Proceed in local CLI/chat mode (`reports/*.json`, `reports/*.md`, `reports/*.html`).
2. **Userbot Setup (Interactive Callback & Channel Bridge):**
   - Ask: *"Would you like to connect the SeeWarrior Telegram Userbot to monitor `https://t.me/OFEosint` (post `36`) and interact with bots including inline callback buttons? (Yes/No)"*
   - If **Yes**: Ask for `api_id` and `api_hash` (or run `python3 -m telegram.userbot`). Use `UserbotAgentBridge` (`read_state`, `click_button`, `send_text`) to view bot messages/buttons and press inline callbacks on behalf of the agent. All outputs are sanitized via `core/sanitizer.py`.
   - If **No**: Skip Telegram userbot queries and rely on built-in OSINT tools + `sites/*.txt`.

## Phase 3: Bot-First Investigation & `/see` Live Tracking
When running in Telegram Bot mode (`python3 -m telegram.report_bot`):
- The owner sends **any known details** directly in chat (`Number`, `Telegram`, `TikTok`, `IP`, `Domain`, `Email`, `Crypto`, `MAC`, `Hash`, `URL`).
- At any time while the scan is running, the owner can send `/see` to view **Already Found** (with `%` validity per parameter) and **Still Pending**.
- Once finished, SeeWarrior delivers the complete report and HTML dossier to `owner_chat_id`.
