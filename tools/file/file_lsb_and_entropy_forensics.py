"""Local Shannon entropy profiler, embedded payload carving scanner & polyglot detector."""

from collections import Counter
import math
from pathlib import Path
from typing import Any, Dict, List

from tools.base import BaseOSINTTool, ToolResult

EMBEDDED_SIGNATURES = [
    (b"PK\x03\x04", "ZIP / OOXML archive"),
    (b"%PDF-", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"-----BEGIN PGP", "PGP armored block"),
]


def shannon_entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = Counter(buf)
    total = len(buf)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


class FileEntropyAndCarvingAudit(BaseOSINTTool):
    name = "file_entropy_and_carving_audit"
    category = "file"
    description = "Computes Shannon entropy (overall & 4KB peak) and scans for embedded/polyglot file signatures locally."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        p = Path(target.strip())
        if not p.exists() or not p.is_file():
            return ToolResult(self.name, self.category, target, "no_data", error="Local file not found.")

        raw = p.read_bytes()[:4_000_000]
        overall_ent = shannon_entropy(raw)
        block_size = 4096
        block_ents = [
            shannon_entropy(raw[i : i + block_size])
            for i in range(0, len(raw), block_size)
            if len(raw[i : i + block_size]) >= 256
        ]
        peak_block_ent = max(block_ents) if block_ents else overall_ent

        embedded_hits: List[Dict[str, Any]] = []
        for sig, label in EMBEDDED_SIGNATURES:
            idx = raw.find(sig, 16)  # skip offset 0..15 primary file header
            if idx != -1:
                embedded_hits.append({"signature": label, "offset_bytes": idx})

        flags: List[str] = []
        if embedded_hits:
            flags.append(f"embedded_secondary_signatures:{len(embedded_hits)}")
        if overall_ent >= 7.85 and p.suffix.lower() in (".txt", ".csv", ".log", ".json", ".xml", ".html", ".py"):
            flags.append("high_entropy_in_text_file")

        return ToolResult(
            self.name,
            self.category,
            str(p),
            "ok",
            data={
                "shannon_entropy_bits_per_byte": overall_ent,
                "peak_4kb_block_entropy": peak_block_ent,
                "embedded_signatures_after_header": embedded_hits,
                "risk_flags": flags,
            },
        )
