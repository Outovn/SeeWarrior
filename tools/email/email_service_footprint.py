"""Strictly public, unauthenticated email footprint across PGP keyservers, Proton HKP, GitHub, and Libravatar."""

import hashlib
import re
import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


def _parse_hkp_index(text: str) -> List[Dict[str, str]]:
    keys: List[Dict[str, str]] = []
    for line in text.splitlines():
        if line.startswith("pub:"):
            parts = line.split(":")
            keys.append({
                "key_id": parts[1] if len(parts) > 1 else "",
                "algo": parts[2] if len(parts) > 2 else "",
                "bits": parts[3] if len(parts) > 3 else "",
                "created_ts": parts[4] if len(parts) > 4 else "",
                "flags": parts[6] if len(parts) > 6 else "",
            })
        elif line.startswith("uid:") and keys:
            uid_raw = urllib.parse.unquote(line.split(":", 2)[1])
            keys[-1]["uid"] = sanitize_external_text(uid_raw, 140)
    return keys[:5]


class EmailPublicAccountProbe(BaseOSINTTool):
    name = "email_public_account_probe"
    category = "email"
    description = "Checks OpenPGP, Ubuntu HKP, Proton public HKP, GitHub email-to-user search, and Libravatar."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        email = target.strip().lower()
        if "@" not in email:
            return ToolResult(self.name, self.category, email, "error", error="Invalid email.")
        if config.get("offline", False):
            return ToolResult(self.name, self.category, email, "skipped")

        encoded = urllib.parse.quote(email)
        md5_hash = hashlib.md5(email.encode("utf-8")).hexdigest()
        sha256_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()

        found_services: List[str] = []
        pgp_records: List[Dict[str, Any]] = []
        github_logins: List[str] = []

        # 1. keys.openpgp.org
        c_openpgp, body_openpgp, _, _, _ = fetch_text(
            f"https://keys.openpgp.org/vks/v1/by-email/{encoded}",
            config,
            timeout=7,
            max_bytes=16_000,
        )
        if c_openpgp == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in body_openpgp:
            found_services.append("OpenPGP (keys.openpgp.org)")
            pgp_records.append({"source": "keys.openpgp.org", "has_key": True})

        # 2. Ubuntu HKP keyserver (machine-readable index)
        c_ubuntu, body_ubuntu, _, _, _ = fetch_text(
            f"https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search={encoded}",
            config,
            timeout=7,
            max_bytes=20_000,
        )
        if c_ubuntu == 200 and "pub:" in body_ubuntu:
            found_services.append("Ubuntu PGP Keyserver")
            for k in _parse_hkp_index(body_ubuntu):
                k["source"] = "keyserver.ubuntu.com"
                pgp_records.append(k)

        # 3. ProtonMail public HKP endpoint (works for proton.me/protonmail.com AND custom Proton domains)
        c_proton, body_proton, _, _, _ = fetch_text(
            f"https://api.protonmail.ch/pks/lookup?op=index&search={encoded}",
            config,
            timeout=7,
            max_bytes=12_000,
        )
        proton_registered = False
        if c_proton == 200 and "pub:" in body_proton:
            proton_registered = True
            found_services.append("Proton PGP Key Directory")
            for k in _parse_hkp_index(body_proton):
                k["source"] = "api.protonmail.ch"
                pgp_records.append(k)

        # 4. GitHub public user/email search
        c_gh, gh_data, _ = fetch_json(
            f"https://api.github.com/search/users?q={encoded}+in:email",
            config,
            timeout=7,
        )
        if c_gh == 200 and isinstance(gh_data, dict):
            for u in gh_data.get("items", [])[:5]:
                login = u.get("login")
                if login:
                    github_logins.append(login)
            if github_logins:
                found_services.append("GitHub (public email match)")

        # 5. Libravatar existence check
        c_lib, _, _, _, _ = fetch_text(
            f"https://seccdn.libravatar.org/avatar/{md5_hash}?d=404",
            config,
            timeout=6,
            max_bytes=1024,
        )
        if c_lib == 200:
            found_services.append("Libravatar")

        # 6. Local pattern clues
        local_part, domain = email.split("@", 1)
        has_plus_tag = "+" in local_part
        base_local = local_part.split("+", 1)[0]
        year_hint = re.findall(r"(?:19[5-9]\d|20[0-2]\d)$", base_local)

        return ToolResult(
            self.name,
            self.category,
            email,
            "ok",
            data={
                "found_services": found_services,
                "proton_pgp_present": proton_registered,
                "github_logins": github_logins,
                "pgp_records": pgp_records,
                "libravatar_sha256_url": f"https://seccdn.libravatar.org/avatar/{sha256_hash}?d=404",
                "has_plus_subaddress": has_plus_tag,
                "canonical_local_part": base_local,
                "possible_birth_or_reg_year": year_hint[0] if year_hint else None,
            },
        )
