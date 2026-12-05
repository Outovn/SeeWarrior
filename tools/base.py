from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import importlib
import pkgutil
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class ToolResult:
    tool_name: str
    category: str
    target: str
    status: str
    data: Dict[str, Any] = field(default_factory=dict)
    confidence_pct: Dict[str, int] = field(default_factory=dict)
    source_url: str = ""
    timestamp_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    error: str = ""
    tech_status: str = ""


class BaseOSINTTool(ABC):
    name: str = "unnamed_tool"
    category: str = "generic"
    description: str = ""
    requires_network: bool = False

    @abstractmethod
    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        raise NotImplementedError


class ToolRegistry:
    @staticmethod
    def discover(category: str) -> List[BaseOSINTTool]:
        instances: List[BaseOSINTTool] = []
        pkg_dir = Path(__file__).parent / category
        if not pkg_dir.exists():
            return instances

        package_name = f"tools.{category}"
        for _, module_name, is_pkg in pkgutil.iter_modules([str(pkg_dir)]):
            if is_pkg or module_name.startswith("_"):
                continue
            module = importlib.import_module(f"{package_name}.{module_name}")
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, BaseOSINTTool)
                    and attr is not BaseOSINTTool
                ):
                    instances.append(attr())
        return instances
