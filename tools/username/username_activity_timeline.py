"""Cross-platform behavioral timeline, UTC sleep/timezone inference & link miner."""

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List

from core.entity_extractor import extract_entities
from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class UsernameActivityFingerprint(BaseOSINTTool):
    name = "username_activity_fingerprint"
    category = "username"
    description = "Aggregates timestamps across GitHub, Reddit, HackerNews, and Bluesky to infer UTC timezone and interests."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped")

        timestamps: List[datetime] = []
        subreddits: Counter[str] = Counter()
        text_corpus: List[str] = []
        sources_hit: List[str] = []

        # 1. Reddit recent comments
        code, r_data, _ = fetch_json(f"https://www.reddit.com/user/{handle}/comments.json?limit=25", config, timeout=7)
        if code == 200 and isinstance(r_data, dict):
            children = (r_data.get("data") or {}).get("children") or []
            if children:
                sources_hit.append("Reddit")
            for ch in children:
                d = ch.get("data") or {}
                if d.get("created_utc"):
                    timestamps.append(datetime.fromtimestamp(float(d["created_utc"]), tz=timezone.utc))
                if d.get("subreddit"):
                    subreddits[d["subreddit"]] += 1
                if d.get("body"):
                    text_corpus.append(sanitize_external_text(d["body"], 300))

        # 2. HackerNews Algolia items
        code, hn_data, _ = fetch_json(
            f"https://hn.algolia.com/api/v1/search_by_date?tags=author_{handle}&hitsPerPage=30",
            config,
            timeout=7,
        )
        if code == 200 and isinstance(hn_data, dict):
            hits = hn_data.get("hits") or []
            if hits:
                sources_hit.append("HackerNews")
            for h in hits:
                if h.get("created_at_i"):
                    timestamps.append(datetime.fromtimestamp(float(h["created_at_i"]), tz=timezone.utc))
                if h.get("comment_text") or h.get("title"):
                    text_corpus.append(sanitize_external_text(str(h.get("comment_text") or h.get("title")), 300))

        # 3. Bluesky public feed
        code, bsky, _ = fetch_json(
            f"https://public.api.bsky.app/xrpc/app.bsky.actor.getAuthorFeed?actor={handle}.bsky.social&limit=25",
            config,
            timeout=7,
        )
        if code == 200 and isinstance(bsky, dict):
            feed = bsky.get("feed") or []
            if feed:
                sources_hit.append("Bluesky")
            for item in feed:
                post = item.get("post") or {}
                rec = post.get("record") or {}
                ts = rec.get("createdAt")
                if ts:
                    try:
                        timestamps.append(datetime.fromisoformat(ts.replace("Z", "+00:00")))
                    except ValueError:
                        pass
                if rec.get("text"):
                    text_corpus.append(sanitize_external_text(rec["text"], 300))

        if not timestamps and not sources_hit:
            return ToolResult(self.name, self.category, handle, "no_data")

        hour_hist = Counter(dt.hour for dt in timestamps)
        weekday_count = sum(1 for dt in timestamps if dt.weekday() < 5)
        weekend_count = len(timestamps) - weekday_count

        sleep_window = None
        inferred_offset = None
        if len(timestamps) >= 6:
            quiet_start = min(range(24), key=lambda h: sum(hour_hist[(h + i) % 24] for i in range(6)))
            sleep_window = f"{quiet_start:02d}:00-{(quiet_start + 6) % 24:02d}:00 UTC"
            mid = (quiet_start + 3) % 24
            off = 3 - mid
            if off > 12:
                off -= 24
            elif off < -12:
                off += 24
            inferred_offset = f"UTC{off:+d}"

        ents = extract_entities(" ".join(text_corpus))
        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok",
            data={
                "sources_analyzed": sources_hit,
                "timestamps_sampled": len(timestamps),
                "peak_utc_hours": [h for h, _ in hour_hist.most_common(4)],
                "sleep_window_utc": sleep_window,
                "inferred_utc_offset": inferred_offset,
                "weekday_vs_weekend": f"{weekday_count}/{weekend_count}",
                "top_subreddits": dict(subreddits.most_common(8)),
                "extracted_emails": ents["emails"][:5],
                "verified_domains": ents["domains"][:8],
                "telegram_handles": ents["telegram_links"][:5],
            },
        )
