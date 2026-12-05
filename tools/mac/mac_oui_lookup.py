"""MAC address analyzer: IEEE OUI offline hypervisor/vendor DB + multi-API live lookup."""

import re
from typing import Any, Dict

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

LOCAL_OUI_DB: Dict[str, tuple[str, str]] = {
    "00:05:69": ("VMware, Inc.", "Virtual Machine"),
    "00:0C:29": ("VMware, Inc.", "Virtual Machine"),
    "00:1C:14": ("VMware, Inc.", "Virtual Machine"),
    "00:50:56": ("VMware, Inc.", "Virtual Machine"),
    "00:15:5D": ("Microsoft Hyper-V", "Virtual Machine"),
    "08:00:27": ("Oracle VirtualBox", "Virtual Machine"),
    "52:54:00": ("QEMU / KVM / libvirt", "Virtual Machine"),
    "00:16:3E": ("XenSource / Xen", "Virtual Machine"),
    "00:1C:42": ("Parallels Desktop", "Virtual Machine"),
    "02:42:AC": ("Docker Container Bridge", "Container"),
    "B8:27:EB": ("Raspberry Pi Foundation", "Embedded / SBC"),
    "DC:A6:32": ("Raspberry Pi Trading", "Embedded / SBC"),
    "E4:5F:01": ("Raspberry Pi Trading", "Embedded / SBC"),
    "D8:3A:DD": ("Raspberry Pi Trading", "Embedded / SBC"),
    "4C:5E:0C": ("MikroTik (RouterBOARD)", "Networking"),
    "CC:2D:E0": ("MikroTik (RouterBOARD)", "Networking"),
    "24:A4:3C": ("Ubiquiti Networks", "Networking"),
    "FC:EC:DA": ("Ubiquiti Networks", "Networking"),
    "24:0A:C4": ("Espressif Inc. (ESP32)", "IoT / MCU"),
    "30:AE:A4": ("Espressif Inc. (ESP32)", "IoT / MCU"),
}


class MacOUILookup(BaseOSINTTool):
    name = "mac_oui_lookup"
    category = "mac"
    description = "Normalizes MAC, detects randomized/VM/container OUI locally, and queries maclookup.app & macvendors.com."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        cleaned = re.sub(r"[^0-9A-Fa-f]", "", target).upper()
        if len(cleaned) != 12:
            return ToolResult(self.name, self.category, target, "error", error="Invalid MAC address length.")
        colon_mac = ":".join(cleaned[i:i+2] for i in range(0, 12, 2))
        oui = colon_mac[:8]
        first_byte = int(cleaned[:2], 16)
        is_laa = bool(first_byte & 0x02)
        is_multicast = bool(first_byte & 0x01)

        local_hit = LOCAL_OUI_DB.get(oui)
        vendor = local_hit[0] if local_hit else None
        device_class = local_hit[1] if local_hit else ("Randomized / Private MAC (LAA)" if is_laa else "Physical Hardware")

        if not vendor and not is_laa and not config.get("offline", False):
            c1, ml, _ = fetch_json(f"https://api.maclookup.app/v2/macs/{oui.replace(':', '')}", config, timeout=6)
            if c1 == 200 and isinstance(ml, dict) and ml.get("found") and ml.get("company"):
                vendor = sanitize_external_text(ml["company"], 100)
            else:
                c2, mv_txt, _, _, _ = fetch_text(f"https://api.macvendors.com/{colon_mac}", config, timeout=6, max_bytes=512)
                if c2 == 200 and mv_txt and "errors" not in mv_txt.lower():
                    vendor = sanitize_external_text(mv_txt, 100)

        return ToolResult(
            self.name,
            self.category,
            colon_mac,
            "ok",
            source_url=f"https://api.maclookup.app/v2/macs/{oui.replace(':', '')}",
            data={
                "normalized_mac": colon_mac,
                "oui_prefix": oui,
                "is_locally_administered_randomized": is_laa,
                "is_multicast": is_multicast,
                "device_class_hint": device_class,
                "vendor": vendor,
            },
        )
