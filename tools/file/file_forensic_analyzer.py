"""Deep local file forensics: hashes, magic bytes, PDF/Office metadata, OS username paths & embedded strings."""

import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List
import xml.etree.ElementTree as ET
import zipfile

from core.entity_extractor import extract_entities
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

MAGIC_PREFIXES = [
    (b"\xff\xd8\xff", "JPEG image"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"GIF8", "GIF image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP / Office OOXML / APK archive"),
    (b"\x7fELF", "Linux ELF executable"),
    (b"MZ", "Windows PE executable"),
    (b"SQLite format 3\x00", "SQLite 3 database"),
]


class FileDeepForensics(BaseOSINTTool):
    name = "file_deep_forensics"
    category = "file"
    description = "Computes MD5/SHA1/SHA256, extracts PDF/Office author metadata, internal OS paths, emails & URLs locally."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        p = Path(target.strip())
        if not p.exists() or not p.is_file():
            return ToolResult(self.name, self.category, target, "no_data", error="Local file not found.")

        raw = p.read_bytes()
        magic_type = "Unknown / Binary or Text"
        for sig, label in MAGIC_PREFIXES:
            if raw.startswith(sig):
                magic_type = label
                break

        doc_meta: Dict[str, Any] = {}
        extra_text = ""

        # PDF metadata extraction
        if raw.startswith(b"%PDF-"):
            head_tail = (raw[:200_000] + raw[-200_000:]).decode("latin-1", errors="ignore")
            for key in ("Author", "Creator", "Producer", "Title", "Subject", "CreationDate", "ModDate"):
                m = re.search(rf"/{key}\s*\(([^)]{{1,160}})\)", head_tail)
                if m:
                    doc_meta[key] = sanitize_external_text(m.group(1), 140)
            extra_text = head_tail

        # Office OOXML (docx/xlsx/pptx) docProps/core.xml + app.xml
        elif raw.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(p, "r") as zf:
                    names = zf.namelist()
                    doc_meta["archive_entries_count"] = len(names)
                    for xml_name in ("docProps/core.xml", "docProps/app.xml"):
                        if xml_name in names:
                            xml_bytes = zf.read(xml_name)[:100_000]
                            extra_text += "\n" + xml_bytes.decode("utf-8", errors="ignore")
                            root = ET.fromstring(xml_bytes)
                            for elem in root.iter():
                                tag_short = elem.tag.split("}", 1)[-1]
                                if elem.text and elem.text.strip() and tag_short in {
                                    "creator", "lastModifiedBy", "created", "modified",
                                    "Company", "Application", "Title", "Subject",
                                }:
                                    doc_meta[tag_short] = sanitize_external_text(elem.text.strip(), 120)
            except Exception:
                pass

        # Printable strings scan for OS paths, emails, URLs (capped to first 1.5MB)
        sample_str = raw[:1_500_000].decode("latin-1", errors="ignore") + "\n" + extra_text
        os_paths: List[str] = sorted(set(re.findall(
            r"(?:[A-Za-z]:\\Users\\[^\\\s\"'<>]{2,40}|/(?:Users|home)/[^/\s\"'<>]{2,40})",
            sample_str,
        )))[:15]
        ents = extract_entities(sample_str)

        return ToolResult(
            self.name,
            self.category,
            str(p),
            "ok",
            data={
                "file_name": p.name,
                "size_bytes": len(raw),
                "magic_type": magic_type,
                "md5": hashlib.md5(raw).hexdigest(),
                "sha1": hashlib.sha1(raw).hexdigest(),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "document_metadata": doc_meta,
                "internal_os_user_paths": os_paths,
                "extracted_emails": ents["emails"][:10],
                "extracted_urls": ents["urls"][:12],
            },
        )
