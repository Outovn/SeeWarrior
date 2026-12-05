"""Multi-registry package-author OSINT across npm, Crates.io, RubyGems, Packagist, NuGet & PyPI."""

from typing import Any, Dict, List, Set

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class DevRegistryLookup(BaseOSINTTool):
    name = "dev_registry_lookup"
    category = "username"
    description = "Queries npm, Crates.io, RubyGems, Packagist, and NuGet for published packages and maintainer emails."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        npm_url = f"https://registry.npmjs.org/-/v1/search?text=maintainer:{handle}&size=8"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped", source_url=npm_url)

        data: Dict[str, Any] = {}
        emails: Set[str] = set()

        # 1. npm
        c_npm, npm, _ = fetch_json(npm_url, config, timeout=8)
        if c_npm == 200 and isinstance(npm, dict) and npm.get("objects"):
            pkgs = []
            for o in npm["objects"][:8]:
                pkg = o.get("package") or {}
                if pkg.get("name"):
                    pkgs.append(sanitize_external_text(pkg["name"], 80))
                for m in pkg.get("maintainers") or []:
                    if isinstance(m, dict) and m.get("email") and m.get("username", "").lower() == handle.lower():
                        emails.add(str(m["email"]).lower())
            if pkgs:
                data["npm_packages"] = pkgs

        # 2. Crates.io (Rust)
        c_cr, cr, _ = fetch_json(f"https://crates.io/api/v1/users/{handle}", config, timeout=7)
        if c_cr == 200 and isinstance(cr, dict) and cr.get("user"):
            u = cr["user"]
            data["crates_io_user"] = {
                "login": u.get("login"),
                "name": sanitize_external_text(u.get("name", "") or "", 80),
                "url": u.get("url"),
            }

        # 3. RubyGems
        c_rg, rg, _ = fetch_json(f"https://rubygems.org/api/v1/profiles/{handle}.json", config, timeout=7)
        if c_rg == 200 and isinstance(rg, dict) and rg.get("handle"):
            data["rubygems_profile"] = {
                "handle": rg.get("handle"),
                "email": rg.get("email"),
                "twitter": rg.get("twitter_username"),
            }
            if rg.get("email") and "@" in str(rg["email"]):
                emails.add(str(rg["email"]).lower())

        # 4. Packagist (PHP Composer vendor)
        c_pk, pk, _ = fetch_json(f"https://packagist.org/packages/list.json?vendor={handle}", config, timeout=7)
        if c_pk == 200 and isinstance(pk, dict) and pk.get("packageNames"):
            data["packagist_packages"] = pk["packageNames"][:10]

        # 5. NuGet (.NET owner search)
        c_ng, ng, _ = fetch_json(f"https://azuresearch-usnc.nuget.org/query?q=owner:{handle}&take=5", config, timeout=7)
        if c_ng == 200 and isinstance(ng, dict) and ng.get("data"):
            data["nuget_packages"] = [p.get("id") for p in ng["data"][:5] if p.get("id")]

        if emails:
            data["emails"] = sorted(emails)

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok" if data else "no_data",
            source_url=npm_url,
            data=data,
        )
