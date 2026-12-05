"""Thread-safe live job tracker enabling the Telegram /see status command."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading
from typing import Any, Dict, List


@dataclass
class InvestigationJob:
    job_id: str
    raw_input: str
    total_tasks: int = 0
    pending_items: List[str] = field(default_factory=list)
    completed_items: List[Dict[str, Any]] = field(default_factory=list)
    status: str = "running"
    started_at_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at_utc: str = ""
    report_paths: List[str] = field(default_factory=list)


class JobTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, InvestigationJob] = {}
        self._latest_job_id: str = ""

    def create_job(self, job_id: str, raw_input: str, pending_items: List[str]) -> InvestigationJob:
        with self._lock:
            job = InvestigationJob(
                job_id=job_id,
                raw_input=raw_input,
                total_tasks=len(pending_items),
                pending_items=list(pending_items),
            )
            self._jobs[job_id] = job
            self._latest_job_id = job_id
            return job

    def mark_tool_done(self, job_id: str, item_label: str, tool_result: Dict[str, Any]) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            if item_label in job.pending_items:
                job.pending_items.remove(item_label)
            job.completed_items.append(tool_result)

    def finish_job(self, job_id: str, report_paths: List[str]) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            job.status = "completed"
            job.finished_at_utc = datetime.now(timezone.utc).isoformat()
            job.report_paths = report_paths

    def format_see_summary(self, job_id: str | None = None) -> str:
        with self._lock:
            jid = job_id or self._latest_job_id
            job = self._jobs.get(jid)
            if not job:
                return "No investigations have been started yet. Send me a target to begin."

            lines = [
                f"Job #{job.job_id} | Status: {job.status.upper()}",
                f"Progress: {len(job.completed_items)}/{job.total_tasks} checks completed",
                "",
                "--- ALREADY FOUND ---",
            ]
            if not job.completed_items:
                lines.append("(nothing completed yet)")
            else:
                for res in job.completed_items:
                    tname = res.get("tool_name", "tool")
                    targ = res.get("target", "")
                    status = res.get("status", "")
                    t_st = res.get("tech_status") or status
                    lines.append(f"[{tname}] ({targ}) -> {t_st} ({status})")
                    data = res.get("data") or {}
                    conf = res.get("confidence_pct") or {}
                    for k, v in data.items():
                        pct = conf.get(k, 0)
                        val_str = str(v)
                        if len(val_str) > 110:
                            val_str = val_str[:107] + "..."
                        lines.append(f"  • {k}: {val_str} ({pct}% valid)")

            lines.append("")
            lines.append("--- STILL PENDING ---")
            if not job.pending_items:
                lines.append("(none — all checks finished)")
            else:
                for p in job.pending_items[:20]:
                    lines.append(f"  ⏳ {p}")
                if len(job.pending_items) > 20:
                    lines.append(f"  ...and {len(job.pending_items) - 20} more")

            return "\n".join(lines)[:4000]
