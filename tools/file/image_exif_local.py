"""Pure-Python JPEG/PNG EXIF, GPS, XMP, dimensions & messenger-recompression forensic inspector."""

from datetime import datetime, timezone
from pathlib import Path
import re
import struct
from typing import Any, Dict, Optional, Tuple

from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult
from tools.gps.gps_geoint_deep import solar_position_utc

try:
    from PIL import Image, ExifTags
except ImportError:
    Image = None

EXIF_TAG_NAMES = {
    0x010F: "Make",
    0x0110: "Model",
    0x0112: "Orientation",
    0x0131: "Software",
    0x0132: "DateTime",
    0x013B: "Artist",
    0x8298: "Copyright",
    0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized",
    0xA431: "BodySerialNumber",
    0xA434: "LensModel",
}


def _read_ifd(tiff: bytes, offset: int, endian: str) -> Dict[int, Any]:
    if offset <= 0 or offset + 2 > len(tiff):
        return {}
    count = struct.unpack_from(endian + "H", tiff, offset)[0]
    pos = offset + 2
    out: Dict[int, Any] = {}
    type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}

    for _ in range(min(count, 128)):
        if pos + 12 > len(tiff):
            break
        tag, typ, cnt, val_raw = struct.unpack_from(endian + "HHII", tiff, pos)
        pos += 12
        elem_sz = type_sizes.get(typ, 1)
        total_sz = elem_sz * cnt
        if total_sz <= 4:
            val_bytes = struct.pack(endian + "I", val_raw)[:total_sz]
        else:
            if val_raw + total_sz > len(tiff):
                continue
            val_bytes = tiff[val_raw : val_raw + total_sz]

        if typ == 2:  # ASCII
            out[tag] = val_bytes.rstrip(b"\x00").decode("utf-8", errors="replace").strip()
        elif typ == 3 and cnt == 1:
            out[tag] = struct.unpack_from(endian + "H", val_bytes, 0)[0]
        elif typ == 4 and cnt == 1:
            out[tag] = struct.unpack_from(endian + "I", val_bytes, 0)[0]
        elif typ in (5, 10):  # RATIONAL / SRATIONAL
            fmt = endian + ("II" if typ == 5 else "ii")
            rats = []
            for i in range(min(cnt, 8)):
                if i * 8 + 8 <= len(val_bytes):
                    num, den = struct.unpack_from(fmt, val_bytes, i * 8)
                    rats.append(num / den if den else 0.0)
            out[tag] = rats if cnt > 1 else (rats[0] if rats else 0.0)
    return out


def _dms_to_deg(dms: Any, ref: str) -> Optional[float]:
    if not isinstance(dms, list) or len(dms) < 3:
        return None
    deg = float(dms[0]) + float(dms[1]) / 60.0 + float(dms[2]) / 3600.0
    if ref in ("S", "W"):
        deg = -deg
    return round(deg, 6)


def parse_exif_bytes(tiff: bytes) -> Tuple[Dict[str, Any], Optional[str], Optional[float]]:
    if len(tiff) < 8:
        return {}, None, None
    bom = tiff[:2]
    endian = "<" if bom == b"II" else (">" if bom == b"MM" else "")
    if not endian:
        return {}, None, None
    ifd0_off = struct.unpack_from(endian + "I", tiff, 4)[0]
    ifd0 = _read_ifd(tiff, ifd0_off, endian)

    merged: Dict[int, Any] = dict(ifd0)
    if 0x8769 in ifd0 and isinstance(ifd0[0x8769], int):
        merged.update(_read_ifd(tiff, ifd0[0x8769], endian))

    exif_clean: Dict[str, Any] = {}
    for tid, name in EXIF_TAG_NAMES.items():
        if tid in merged and merged[tid] not in (None, ""):
            exif_clean[name] = sanitize_external_text(str(merged[tid]), 120)

    gps_decimal: Optional[str] = None
    gps_alt: Optional[float] = None
    if 0x8825 in ifd0 and isinstance(ifd0[0x8825], int):
        gps_ifd = _read_ifd(tiff, ifd0[0x8825], endian)
        lat = _dms_to_deg(gps_ifd.get(2), str(gps_ifd.get(1, "N")))
        lon = _dms_to_deg(gps_ifd.get(4), str(gps_ifd.get(3, "E")))
        if lat is not None and lon is not None and (-90 <= lat <= 90 and -180 <= lon <= 180):
            gps_decimal = f"{lat},{lon}"
        if isinstance(gps_ifd.get(6), (int, float)):
            gps_alt = round(float(gps_ifd[6]), 2)

    return exif_clean, gps_decimal, gps_alt


def inspect_image_binary(raw: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "format": None,
        "size_px": None,
        "exif_tags": {},
        "gps_decimal": None,
        "gps_altitude_m": None,
        "xmp_software_or_creator": [],
        "trailing_bytes_after_eof": 0,
    }

    if raw.startswith(b"\xff\xd8"):
        info["format"] = "JPEG"
        pos = 2
        while pos + 4 <= len(raw):
            if raw[pos] != 0xFF:
                break
            marker = raw[pos + 1]
            pos += 2
            if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
                continue
            if marker == 0xDA:  # Start of Scan
                break
            seg_len = struct.unpack_from(">H", raw, pos)[0]
            payload = raw[pos + 2 : pos + seg_len]
            pos += seg_len
            if marker in (0xC0, 0xC2) and len(payload) >= 5:
                h, w = struct.unpack_from(">HH", payload, 1)
                info["size_px"] = [w, h]
            elif marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
                exif_clean, gps_dec, gps_alt = parse_exif_bytes(payload[6:])
                info["exif_tags"].update(exif_clean)
                info["gps_decimal"] = gps_dec
                info["gps_altitude_m"] = gps_alt
            elif marker == 0xE1 and b"http://ns.adobe.com/xap/1.0/" in payload[:40]:
                xmp_txt = payload.decode("utf-8", errors="ignore")
                creators = re.findall(r"<(?:xmp:CreatorTool|dc:creator|photoshop:City)[^>]*>([^<]+)<", xmp_txt)
                info["xmp_software_or_creator"] = [sanitize_external_text(c, 80) for c in creators[:6]]
            elif marker == 0xFE:
                info["jpeg_comment"] = sanitize_external_text(payload.decode("utf-8", errors="ignore"), 200)

        eoi_idx = raw.rfind(b"\xff\xd9")
        if eoi_idx != -1:
            info["trailing_bytes_after_eof"] = max(0, len(raw) - (eoi_idx + 2))

    elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
        info["format"] = "PNG"
        pos = 8
        png_text: Dict[str, str] = {}
        while pos + 12 <= len(raw):
            clen, ctype = struct.unpack_from(">I4s", raw, pos)
            cdata = raw[pos + 8 : pos + 8 + clen]
            pos += 12 + clen
            if ctype == b"IHDR" and len(cdata) >= 8:
                w, h = struct.unpack_from(">II", cdata, 0)
                info["size_px"] = [w, h]
            elif ctype == b"tEXt" and b"\x00" in cdata:
                k, v = cdata.split(b"\x00", 1)
                png_text[sanitize_external_text(k.decode("latin-1"), 40)] = sanitize_external_text(v.decode("latin-1", errors="ignore"), 160)
            elif ctype == b"eXIf":
                exif_clean, gps_dec, gps_alt = parse_exif_bytes(cdata)
                info["exif_tags"].update(exif_clean)
                info["gps_decimal"] = gps_dec
                info["gps_altitude_m"] = gps_alt
            elif ctype == b"IEND":
                info["trailing_bytes_after_eof"] = max(0, len(raw) - pos)
                break
        if png_text:
            info["png_text_chunks"] = png_text

    # Messenger recompression heuristic
    sz = info.get("size_px")
    if sz and not info["exif_tags"]:
        max_side = max(sz)
        if max_side == 1280 and info["format"] == "JPEG":
            info["messenger_recompression_hint"] = "Matches Telegram standard photo compression (max 1280px, stripped EXIF)"
        elif max_side == 1600 and info["format"] == "JPEG":
            info["messenger_recompression_hint"] = "Matches WhatsApp standard photo compression (max 1600px, stripped EXIF)"

    return info


class LocalImageExifInspector(BaseOSINTTool):
    name = "image_exif_local"
    category = "file"
    description = "Pure-Python binary EXIF/TIFF/GPS, XMP, PNG chunk, trailing-payload & messenger compression inspector."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        p = Path(target.strip())
        if not p.exists() or not p.is_file():
            return ToolResult(self.name, self.category, target, "no_data", error="Local file not found.")

        try:
            raw = p.read_bytes()
            info = inspect_image_binary(raw)
            if not info.get("format") and Image is not None:
                with Image.open(p) as img:
                    info["format"] = img.format
                    info["size_px"] = list(img.size)
                    exif_raw = img.getexif()
                    if exif_raw:
                        info["exif_tags"] = {
                            ExifTags.TAGS.get(k, str(k)): sanitize_external_text(str(v), 120)
                            for k, v in exif_raw.items()
                        }

            if not info.get("format"):
                return ToolResult(self.name, self.category, str(p), "no_data")

            # Bellingcat-grade Sun/Shadow Timestamp Verification if both GPS and DateTimeOriginal exist
            exif_tags = info.get("exif_tags") or {}
            gps_dec = info.get("gps_decimal")
            dt_orig = exif_tags.get("DateTimeOriginal") or exif_tags.get("DateTime")
            if gps_dec and dt_orig:
                try:
                    lat_s, lon_s = gps_dec.split(",", 1)
                    dt_parsed = datetime.strptime(str(dt_orig)[:19], "%Y:%m:%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    info["solar_angle_at_exif_utc"] = solar_position_utc(float(lat_s), float(lon_s), dt_parsed)
                except Exception:
                    pass

            serial = exif_tags.get("BodySerialNumber")
            if serial:
                info["camera_serial_pivots"] = {
                    "stolencamerafinder": f"https://www.stolencamerafinder.com/?serial={serial}",
                    "cameratrace": f"https://www.cameratrace.com/trace?serial={serial}",
                }

            info["photo_forensic_pivots"] = {
                "google_lens": "https://images.google.com/",
                "yandex_images": "https://yandex.ru/images/",
                "tineye": "https://tineye.com/",
                "duplichecker": "https://www.duplichecker.com/reverse-image-search.php",
                "fotoforensics": "https://fotoforensics.com/",
                "29a_forensics": "https://29a.ch/photo-forensics/",
            }

            return ToolResult(self.name, self.category, str(p), "ok", data=info)
        except Exception as exc:
            return ToolResult(self.name, self.category, target, "error", error=str(exc))
