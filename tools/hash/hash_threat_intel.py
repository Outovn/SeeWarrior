"""Live file-hash threat intel across MalwareBazaar, ThreatFox, and CIRCL Hashlookup (NSRL)."""

import re
from typing import Any, Dict

from core.http_client import fetch_json
from core.sanitizer import sanitize_structure
from tools.base import BaseOSINTTool, ToolResult


class HashThreatIntel(BaseOSINTTool):
    name = "hash_live_intel"
    category = "hash"
    description = "Queries MalwareBazaar, ThreatFox, and CIRCL NSRL hashlookup for malware family or known-clean software identity."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        h = target.strip().lower()
        if not re.match(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$", h):
            return ToolResult(self.name, self.category, h, "skipped")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, h, "skipped")

        algo = {32: "md5", 40: "sha1", 64: "sha256"}[len(h)]
        data: Dict[str, Any] = {"algorithm": algo.upper()}

        # 1. CIRCL Hashlookup (identifies known clean OS/NSRL files)
        c_circl, circl, _ = fetch_json(f"https://hashlookup.circl.lu/lookup/{algo}/{h}", config, timeout=8)
        if c_circl == 200 and isinstance(circl, dict) and circl.get("FileName"):
            clean_c = sanitize_structure(circl)
            data["circl_known_clean_file"] = {
                "filename": clean_c.get("FileName"),
                "product": clean_c.get("ProductName"),
                "source": clean_c.get("source"),
            }

        # 2. MalwareBazaar
        c_mb, mb, _ = fetch_json(
            "https://mb-api.abuse.ch/api/v1/",
            config,
            method="POST",
            data={"query": "get_info", "hash": h},
            timeout=9,
        )
        if c_mb == 200 and isinstance(mb, dict) and mb.get("query_status") == "ok":
            entry = sanitize_structure((mb.get("data") or [{}])[0])
            data["malware_family"] = entry.get("signature") or "malware_listed"
            data["malwarebazaar_match"] = {
                "file_name": entry.get("file_name"),
                "file_type": entry.get("file_type"),
                "signature": entry.get("signature"),
                "tags": entry.get("tags"),
                "first_seen": entry.get("first_seen"),
                "delivery_method": entry.get("delivery_method"),
            }
            data["threat_matches"] = [f"MalwareBazaar:{entry.get('signature') or entry.get('file_type')}"]

        # 3. ThreatFox
        c_tf, tf, _ = fetch_json(
            "https://threatfox-api.abuse.ch/api/v1/",
            config,
            method="POST",
            json_body={"query": "search_hash", "hash": h},
            timeout=9,
        )
        if c_tf == 200 and isinstance(tf, dict) and tf.get("query_status") == "ok":
            items = sanitize_structure(tf.get("data") or [])
            data["threatfox_iocs"] = items[:5]
            if items:
                data.setdefault("threat_matches", []).append(f"ThreatFox:{items[0].get('malware_printable', 'IOC')}")

        status = "ok" if len(data) > 1 else "no_data"
        return ToolResult(
            self.name,
            self.category,
            h,
            status,
            source_url=f"https://bazaar.abuse.ch/browse.php?search={h}",
            data=data,
        )
