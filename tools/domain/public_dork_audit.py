import urllib.parse
from typing import Any, Dict
from tools.base import BaseOSINTTool, ToolResult


class DomainPublicDorkAudit(BaseOSINTTool):
    name = "domain_public_dork_audit"
    category = "domain"
    description = "Generates multi-engine OSINT dorks (Google, Bing, Yandex, Shodan, LeakIX, Wayback) for public docs, panels, and subdomains."
    requires_network = False

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        q_sub = urllib.parse.quote(f"site:*.{domain} -www")
        q_docs = urllib.parse.quote(f"site:{domain} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)")
        q_open_dir = urllib.parse.quote(f'site:{domain} intitle:"index of"')
        q_panels = urllib.parse.quote(f"site:{domain} (inurl:admin OR inurl:login OR inurl:dashboard OR inurl:swagger)")
        q_gh = urllib.parse.quote(f'site:github.com "{domain}"')
        q_pb = urllib.parse.quote(f'site:pastebin.com "{domain}"')
        q_yandex_docs = urllib.parse.quote(f"host:{domain} (mime:pdf OR mime:doc OR mime:xls)")
        q_bing_feed = urllib.parse.quote(f"site:{domain} contains:pdf")

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            data={
                "google_subdomains": f"https://www.google.com/search?q={q_sub}",
                "google_public_documents": f"https://www.google.com/search?q={q_docs}",
                "google_open_directories": f"https://www.google.com/search?q={q_open_dir}",
                "google_admin_api_panels": f"https://www.google.com/search?q={q_panels}",
                "google_github_mentions": f"https://www.google.com/search?q={q_gh}",
                "google_pastebin_mentions": f"https://www.google.com/search?q={q_pb}",
                "yandex_host_docs": f"https://yandex.ru/search/?text={q_yandex_docs}",
                "bing_contains_docs": f"https://www.bing.com/search?q={q_bing_feed}",
                "shodan_hostname": f"https://www.shodan.io/search?query=hostname:{urllib.parse.quote(domain)}",
                "leakix_domain": f"https://leakix.net/domain/{domain}",
                "wayback_wildcards": f"https://web.archive.org/web/*/{domain}/*",
            },
        )
