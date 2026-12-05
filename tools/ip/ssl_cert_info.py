from typing import Any, Dict

from core.tls_parser import fetch_tls_cert
from tools.base import BaseOSINTTool, ToolResult


class IPSSLCertInspector(BaseOSINTTool):
    name = "ip_tls_certificate"
    category = "ip"
    description = "Retrieves and DER-decodes public TLS certificate Subject, Issuer, SANs, and SHA-256 fingerprint on port 443."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        if config.get("offline", False):
            return ToolResult(self.name, self.category, target, "skipped")
        try:
            info = fetch_tls_cert(target.strip(), port=443, timeout=6)
            if not info:
                return ToolResult(self.name, self.category, target, "no_data")
            return ToolResult(self.name, self.category, target, "ok", data=info)
        except Exception as exc:
            return ToolResult(self.name, self.category, target, "no_data", error=str(exc))
