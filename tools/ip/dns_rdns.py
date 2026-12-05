"""IP classification, DoH PTR fallback, Forward-Confirmed rDNS (FCrDNS) & cloud provider fingerprinting."""

import ipaddress
import socket
from typing import Any, Dict

from core.http_client import doh_resolve
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

CLOUD_RDNS_SIGNATURES = {
    "amazonaws.com": "Amazon AWS",
    "googleusercontent.com": "Google Cloud (GCP)",
    "cloudapp.azure.com": "Microsoft Azure",
    "cloudflare": "Cloudflare",
    "your-server.de": "Hetzner Online",
    "hetzner": "Hetzner Online",
    "digitalocean": "DigitalOcean",
    "ovh.": "OVHcloud",
    "vultr.com": "Vultr",
    "linode": "Akamai / Linode",
    "contaboserver": "Contabo",
    "selectel": "Selectel",
    "yandex": "Yandex Cloud",
    "timeweb": "Timeweb Cloud",
}


class IPClassificationAndRDNS(BaseOSINTTool):
    name = "ip_classification_rdns"
    category = "ip"
    description = "Validates IPv4/IPv6, resolves PTR via socket/DoH, verifies FCrDNS, and fingerprints cloud hosters."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        try:
            ip_obj = ipaddress.ip_address(target.strip())
        except ValueError as exc:
            return ToolResult(self.name, self.category, target, "error", error=str(exc))

        rdns_host = None
        fcrdns_verified = False
        cloud_hint = None

        if not config.get("offline", False) and ip_obj.is_global:
            try:
                socket.setdefaulttimeout(min(5, int(config.get("request_timeout_sec", 8))))
                rdns_host = socket.gethostbyaddr(str(ip_obj))[0]
            except OSError:
                ptr_ans = doh_resolve(ip_obj.reverse_pointer, "PTR", config)
                if ptr_ans:
                    rdns_host = str(ptr_ans[0].get("data", "")).rstrip(".") or None

            if rdns_host:
                rdns_host = sanitize_external_text(rdns_host, 180)
                qtype = "A" if ip_obj.version == 4 else "AAAA"
                fwd_ips = [str(a.get("data", "")) for a in doh_resolve(rdns_host, qtype, config)]
                fcrdns_verified = str(ip_obj) in fwd_ips
                low_h = rdns_host.lower()
                for sig, label in CLOUD_RDNS_SIGNATURES.items():
                    if sig in low_h:
                        cloud_hint = label
                        break

        return ToolResult(
            self.name,
            self.category,
            str(ip_obj),
            "ok",
            data={
                "version": ip_obj.version,
                "is_global": ip_obj.is_global,
                "is_private": ip_obj.is_private,
                "reverse_pointer": ip_obj.reverse_pointer,
                "rdns_hostname": rdns_host,
                "fcrdns_verified": fcrdns_verified,
                "cloud_provider_rdns_hint": cloud_hint,
            },
        )
