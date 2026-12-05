"""HTTP security header grader, server/tech leakage detector & CDN/WAF header profiler."""

from typing import Any, Dict, List

from core.http_client import get_session
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

SEC_HEADERS = [
    ("strict-transport-security", 25, "HSTS"),
    ("content-security-policy", 25, "CSP"),
    ("x-frame-options", 15, "X-Frame-Options"),
    ("x-content-type-options", 15, "X-Content-Type-Options"),
    ("referrer-policy", 10, "Referrer-Policy"),
    ("permissions-policy", 10, "Permissions-Policy"),
]


class DomainHTTPHeaders(BaseOSINTTool):
    name = "domain_http_headers"
    category = "domain"
    description = "Audits HTTP security headers (score/grade), server/X-Powered-By leakage, and CDN/WAF signatures."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        url = f"https://{domain}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped", source_url=url)

        sess = get_session(config.get("user_agent"))
        if sess is None:
            return ToolResult(self.name, self.category, domain, "skipped", source_url=url)

        try:
            resp = sess.get(url, timeout=int(config.get("request_timeout_sec", 9)), allow_redirects=True)
            low_hdrs = {k.lower(): sanitize_external_text(v, 240) for k, v in resp.headers.items()}

            score = 0
            present: Dict[str, str] = {}
            missing: List[str] = []
            for hkey, pts, label in SEC_HEADERS:
                if hkey in low_hdrs:
                    score += pts
                    present[label] = low_hdrs[hkey]
                else:
                    missing.append(label)

            grade = "A" if score >= 85 else ("B" if score >= 65 else ("C" if score >= 45 else ("D" if score >= 25 else "F")))
            tech_leaks = {
                k: low_hdrs[k]
                for k in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")
                if k in low_hdrs
            }
            cdn_waf = [
                sig for sig in ("cf-ray", "x-amz-cf-id", "x-sucuri-id", "x-akamai-transformed", "x-fastly-request-id")
                if sig in low_hdrs
            ]

            return ToolResult(
                self.name,
                self.category,
                domain,
                "ok",
                source_url=resp.url,
                data={
                    "status_code": resp.status_code,
                    "final_url": resp.url,
                    "security_score": score,
                    "security_grade": grade,
                    "present_security_headers": present,
                    "missing_security_headers": missing,
                    "tech_header_leaks": tech_leaks,
                    "cdn_waf_headers": cdn_waf,
                    "cors_acao": low_hdrs.get("access-control-allow-origin"),
                },
            )
        except Exception as exc:
            return ToolResult(self.name, self.category, domain, "error", source_url=url, error=str(exc))
