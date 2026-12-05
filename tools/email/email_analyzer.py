import hashlib
import re
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult

DISPOSABLE_DOMAINS = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "temp-mail.org",
    "yopmail.com", "trashmail.com", "getnada.com", "sharklasers.com", "dispostable.com",
}


class EmailAnalyzer(BaseOSINTTool):
    name = "email_syntax_and_pivots"
    category = "email"
    description = "Parses email into local_part/domain, checks disposable list, and computes Gravatar hashes."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        email = target.strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            return ToolResult(self.name, self.category, email, "error", error="Invalid email format.")
        local_part, domain = email.split("@", 1)
        md5_hash = hashlib.md5(email.encode("utf-8")).hexdigest()
        sha256_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
        return ToolResult(
            self.name, self.category, email, "ok",
            data={
                "local_part": local_part,
                "domain": domain,
                "is_disposable_domain": domain in DISPOSABLE_DOMAINS,
                "gravatar_md5": md5_hash,
                "gravatar_sha256": sha256_hash,
                "gravatar_profile_url": f"https://en.gravatar.com/{md5_hash}.json",
            },
        )
