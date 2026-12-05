"""Cross-platform SSH public key SHA256 fingerprinter & avatar hash/reuse correlator."""

import base64
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import re
from typing import Any, Dict, List
import urllib.parse

from core.http_client import fetch_json, fetch_text, get_session
from tools.base import BaseOSINTTool, ToolResult


def compute_openssh_sha256_fp(key_line: str) -> str | None:
    """Compute exact `SHA256:<b64>` fingerprint matching `ssh-keygen -lf` from an OpenSSH public key line."""
    parts = key_line.strip().split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        return None
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except Exception:
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return f"SHA256:{digest}"


class UsernameAvatarAndSSHKeys(BaseOSINTTool):
    name = "username_avatar_and_ssh_keys"
    category = "username"
    description = "Extracts OpenSSH SHA256 key fingerprints across GitHub/GitLab/Codeberg and hashes avatars for cross-platform reuse."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        handle = target.strip().lstrip("@")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, handle, "skipped")

        # 1. Cross-forge SSH public key fingerprinting
        forges = {
            "GitHub": f"https://github.com/{handle}.keys",
            "GitLab": f"https://gitlab.com/{handle}.keys",
            "Codeberg": f"https://codeberg.org/{handle}.keys",
        }
        ssh_by_forge: Dict[str, List[Dict[str, str]]] = {}
        fp_to_forges: Dict[str, List[str]] = defaultdict(list)

        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = {pool.submit(fetch_text, u, config, timeout=6, max_bytes=24_000): f for f, u in forges.items()}
            for fut in as_completed(futs):
                forge = futs[fut]
                sc, body, _, _, _ = fut.result()
                if sc == 200 and body:
                    keys_parsed: List[Dict[str, str]] = []
                    for ln in body.splitlines():
                        fp = compute_openssh_sha256_fp(ln)
                        if fp:
                            ktype = ln.strip().split()[0]
                            keys_parsed.append({"type": ktype, "fingerprint": fp})
                            fp_to_forges[fp].append(forge)
                    if keys_parsed:
                        ssh_by_forge[forge] = keys_parsed[:10]

        reused_ssh_fps = {fp: sorted(set(fs)) for fp, fs in fp_to_forges.items() if len(set(fs)) >= 2}

        # 2. Discover & hash public avatars across platforms
        avatar_urls: Dict[str, str] = {}
        c_gh, gh, _ = fetch_json(f"https://api.github.com/users/{handle}", config, timeout=6)
        if c_gh == 200 and isinstance(gh, dict) and gh.get("avatar_url"):
            avatar_urls["GitHub"] = str(gh["avatar_url"])

        c_bs, bs, _ = fetch_json(f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={handle}.bsky.social", config, timeout=6)
        if c_bs == 200 and isinstance(bs, dict) and bs.get("avatar"):
            avatar_urls["Bluesky"] = str(bs["avatar"])

        c_ms, ms, _ = fetch_json(f"https://mastodon.social/api/v1/accounts/lookup?acct={handle}", config, timeout=6)
        if c_ms == 200 and isinstance(ms, dict) and ms.get("avatar") and "missing.png" not in str(ms["avatar"]):
            avatar_urls["Mastodon"] = str(ms["avatar"])

        c_gl, gl, _ = fetch_json(f"https://gitlab.com/api/v4/users?username={handle}", config, timeout=6)
        if c_gl == 200 and isinstance(gl, list) and gl and gl[0].get("avatar_url"):
            avatar_urls["GitLab"] = str(gl[0]["avatar_url"])

        c_tg, tg_html, _, _, _ = fetch_text(f"https://t.me/{handle}", config, timeout=6, max_bytes=60_000)
        if c_tg == 200 and "tgme_page_photo_image" in tg_html:
            m = re.search(r'<img class="tgme_page_photo_image" src="([^"]+)"', tg_html)
            if m:
                avatar_urls["Telegram"] = m.group(1)

        avatar_hashes: Dict[str, Dict[str, Any]] = {}
        sha_to_plats: Dict[str, List[str]] = defaultdict(list)
        reverse_pivots: Dict[str, Dict[str, str]] = {}
        sess = get_session(config.get("user_agent"))
        if sess is not None and avatar_urls:
            def _fetch_hash(plat: str, aurl: str) -> tuple[str, str, Dict[str, Any] | None]:
                try:
                    r = sess.get(aurl, timeout=6)
                    if r.status_code == 200 and 100 <= len(r.content) <= 500_000:
                        sha = hashlib.sha256(r.content).hexdigest()
                        md5 = hashlib.md5(r.content).hexdigest()
                        return plat, aurl, {"sha256": sha, "md5": md5, "bytes": len(r.content), "url": aurl}
                except Exception:
                    pass
                return plat, aurl, None

            with ThreadPoolExecutor(max_workers=5) as pool:
                for fut in as_completed([pool.submit(_fetch_hash, p, u) for p, u in avatar_urls.items()]):
                    plat, aurl, hinfo = fut.result()
                    if hinfo:
                        avatar_hashes[plat] = hinfo
                        sha_to_plats[hinfo["sha256"]].append(plat)
                        enc = urllib.parse.quote(aurl, safe="")
                        reverse_pivots[plat] = {
                            "yandex_images": f"https://yandex.ru/images/search?rpt=imageview&url={enc}",
                            "tineye": f"https://tineye.com/search?url={enc}",
                            "google_lens": f"https://lens.google.com/uploadbyurl?url={enc}",
                        }

        identical_avatars = {sha: sorted(ps) for sha, ps in sha_to_plats.items() if len(ps) >= 2}

        data: Dict[str, Any] = {}
        if ssh_by_forge:
            data["ssh_keys_by_forge"] = ssh_by_forge
        if reused_ssh_fps:
            data["ssh_key_reused_across_forges"] = reused_ssh_fps
        if avatar_hashes:
            data["avatar_hashes"] = avatar_hashes
            data["avatar_reverse_image_pivots"] = reverse_pivots
        if identical_avatars:
            data["identical_avatar_clusters"] = identical_avatars

        return ToolResult(
            self.name,
            self.category,
            handle,
            "ok" if data else "no_data",
            data=data,
        )
