import ipaddress
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult


class IPCidrSubnetInfo(BaseOSINTTool):
    name = "ip_cidr_subnet_info"
    category = "ip"
    description = "Computes /24 (IPv4) or /64 (IPv6) network boundaries and address counts."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        try:
            ip_obj = ipaddress.ip_address(target.strip())
            prefix = 24 if ip_obj.version == 4 else 64
            net = ipaddress.ip_network(f"{ip_obj}/{prefix}", strict=False)
            return ToolResult(
                self.name, self.category, str(ip_obj), "ok",
                data={
                    "assumed_cidr": str(net),
                    "network_address": str(net.network_address),
                    "broadcast_address": str(getattr(net, "broadcast_address", "")),
                    "num_addresses": net.num_addresses,
                },
            )
        except ValueError as exc:
            return ToolResult(self.name, self.category, target, "error", error=str(exc))
