"""Cryptographic hash & encoded token classifier with Shannon entropy and threat-intel pivots."""

from collections import Counter
import math
import re
from typing import Any, Dict, List
from tools.base import BaseOSINTTool, ToolResult

HASH_PATTERNS = [
    ("MD5 / NTLM", r"^[a-fA-F0-9]{32}$"),
    ("SHA-1", r"^[a-fA-F0-9]{40}$"),
    ("SHA-224", r"^[a-fA-F0-9]{56}$"),
    ("SHA-256 / SHA3-256 / BLAKE2s", r"^[a-fA-F0-9]{64}$"),
    ("SHA-384", r"^[a-fA-F0-9]{96}$"),
    ("SHA-512 / SHA3-512 / BLAKE2b", r"^[a-fA-F0-9]{128}$"),
    ("CRC32", r"^[a-fA-F0-9]{8}$"),
    ("bcrypt", r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$"),
    ("Argon2", r"^\$argon2(i|d|id)\$v=\d+\$"),
    ("PBKDF2-SHA256", r"^pbkdf2_sha256\$\d+\$"),
    ("SSH SHA256 Fingerprint", r"^SHA256:[A-Za-z0-9+/=]{43}$"),
    ("UUID v1-v5", r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[1-5][a-fA-F0-9]{3}-[89abAB][a-fA-F0-9]{3}-[a-fA-F0-9]{12}$"),
    ("JWT Token", r"^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$"),
]


class HashIdentifier(BaseOSINTTool):
    name = "hash_identifier"
    category = "hash"
    description = "Identifies hash/digest/token formats, computes string entropy, and builds VT/MalwareBazaar/CIRCL links."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        h = target.strip()
        matches: List[str] = [name for name, pat in HASH_PATTERNS if re.match(pat, h)]
        counts = Counter(h)
        ent = round(-sum((c / len(h)) * math.log2(c / len(h)) for c in counts.values()), 3) if h else 0.0
        is_hex = bool(re.match(r"^[a-fA-F0-9]+$", h))
        return ToolResult(
            self.name,
            self.category,
            h,
            "ok" if matches else "no_data",
            data={
                "possible_types": matches,
                "length": len(h),
                "is_hexadecimal": is_hex,
                "char_shannon_entropy": ent,
                "virustotal_url": f"https://www.virustotal.com/gui/file/{h}",
                "malwarebazaar_url": f"https://bazaar.abuse.ch/browse.php?search={h}",
                "circl_hashlookup_url": f"https://hashlookup.circl.lu/lookup/sha256/{h}" if len(h) == 64 else None,
            },
        )
