"""Deep developer ecosystem OSINT: npm maintainer emails/packages, GitLab projects/SSH keys, DockerHub, HuggingFace."""

from typing import Any, Dict, List, Set

from core.entity_extractor import extract_entities
from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class UsernameEcosystemDeepFootprint(BaseOSINTTool):
    name = "username_ecosystem_deep_footprint"
    category = "username"
    description = "Queries npm (maintainer emails & packages), GitLab (projects & SSH keys), DockerHub, and HuggingFace."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped")

        data: Dict[str, Any] = {}
        emails: Set[str] = set()
        domains: Set[str] = set()

        # 1. npm Registry (maintainer search often exposes maintainer email!)
        c_npm, npm_d, _ = fetch_json(
            "https://registry.npmjs.org/-/v1/search",
            config,
            params={"text": f"maintainer:{handle}", "size": 10},
            timeout=8,
        )
        if c_npm == 200 and isinstance(npm_d, dict) and npm_d.get("objects"):
            pkgs: List[str] = []
            for obj in npm_d["objects"][:10]:
                pkg = obj.get("package") or {}
                if pkg.get("name"):
                    pkgs.append(sanitize_external_text(pkg["name"], 80))
                for m in pkg.get("maintainers", []) or []:
                    if isinstance(m, dict) and m.get("username", "").lower() == handle.lower():
                        em = str(m.get("email", "")).strip().lower()
                        if "@" in em:
                            emails.add(em)
            if pkgs:
                data["npm_packages"] = pkgs

        # 2. GitLab profile + projects + SSH keys
        c_gl, gl_users, _ = fetch_json(
            "https://gitlab.com/api/v4/users",
            config,
            params={"username": handle},
            timeout=8,
        )
        if c_gl == 200 and isinstance(gl_users, list) and gl_users:
            u = gl_users[0]
            uid = u.get("id")
            gl_info: Dict[str, Any] = {
                "id": uid,
                "name": sanitize_external_text(u.get("name", ""), 80),
                "web_url": u.get("web_url"),
            }
            if uid:
                c_gp, gl_projs, _ = fetch_json(
                    f"https://gitlab.com/api/v4/users/{uid}/projects",
                    config,
                    params={"per_page": 10, "order_by": "updated_at"},
                    timeout=8,
                )
                if c_gp == 200 and isinstance(gl_projs, list):
                    gl_info["public_projects"] = [p.get("path_with_namespace") for p in gl_projs[:8] if p.get("path_with_namespace")]
            _, gl_keys, _, _, _ = fetch_text(f"https://gitlab.com/{handle}.keys", config, timeout=6, max_bytes=16_000)
            if gl_keys and "ssh-" in gl_keys:
                gl_info["ssh_keys_count"] = len([ln for ln in gl_keys.splitlines() if ln.strip()])
            data["gitlab_profile"] = gl_info

        # 3. DockerHub public repositories
        c_dk, dk, _ = fetch_json(
            f"https://hub.docker.com/v2/repositories/{handle}/?page_size=10",
            config,
            timeout=8,
        )
        if c_dk == 200 and isinstance(dk, dict) and dk.get("results"):
            data["dockerhub_repos"] = [
                {
                    "name": r.get("name"),
                    "pulls": r.get("pull_count"),
                    "description": sanitize_external_text(r.get("description", "") or "", 100),
                }
                for r in dk["results"][:8]
            ]

        # 4. HuggingFace public models
        c_hf, hf, _ = fetch_json(
            f"https://huggingface.co/api/models?author={handle}&limit=10",
            config,
            timeout=8,
        )
        if c_hf == 200 and isinstance(hf, list) and hf:
            data["huggingface_models"] = [m.get("id") for m in hf[:10] if isinstance(m, dict) and m.get("id")]

        if emails:
            data["emails"] = sorted(emails)
        if domains:
            data["verified_domains"] = sorted(domains)

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok" if data else "no_data",
            data=data,
        )
