"""Deep domain infrastructure, SPF SaaS vendor decoding, TXT verification tokens & DER TLS cert."""

import re
from typing import Any, Dict, List

from core.http_client import doh_resolve
from core.sanitizer import sanitize_external_text
from core.tls_parser import fetch_tls_cert
from tools.base import BaseOSINTTool, ToolResult

TXT_VERIFICATION_PREFIXES = {
    "google-site-verification=": "Google Search Console / Workspace",
    "facebook-domain-verification=": "Meta / Facebook Business",
    "apple-domain-verification=": "Apple Business / iCloud",
    "ms=": "Microsoft 365",
    "atlassian-domain-verification=": "Atlassian (Jira/Confluence)",
    "slack-domain-verification=": "Slack",
    "stripe-verification=": "Stripe",
    "docusign=": "DocuSign",
    "notion-domain-verification=": "Notion",
    "yandex-verification=": "Yandex Webmaster",
    "zoom_verify_": "Zoom",
    "hubspot-developer-verification=": "HubSpot",
    "miro-verification=": "Miro",
    "adobe-idp-site-verification=": "Adobe Enterprise",
    "openai-domain-verification=": "OpenAI",
    "anthropic-domain-verification=": "Anthropic",
}

SPF_VENDORS = {
    "_spf.google.com": "Google Workspace",
    "spf.protection.outlook.com": "Microsoft 365",
    "sendgrid.net": "SendGrid",
    "mailgun.org": "Mailgun",
    "amazonses.com": "Amazon SES",
    "servers.mcsv.net": "Mailchimp",
    "spf.mandrillapp.com": "Mandrill",
    "hubspotemail.net": "HubSpot",
    "_spf.salesforce.com": "Salesforce",
    "mail.zendesk.com": "Zendesk",
    "spf.protonmail.ch": "Proton Mail",
    "_spf.yandex.net": "Yandex 360",
    "spf.mail.ru": "VK WorkSpace",
    "_spf.cloudflare.com": "Cloudflare",
}


class DomainInfraFingerprint(BaseOSINTTool):
    name = "domain_deep_infra_fingerprint"
    category = "domain"
    description = "Resolves A/AAAA/NS/TXT via DoH, decodes TXT SaaS verification tokens & SPF vendors, and inspects TLS cert."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped")

        a_recs = [a.get("data") for a in doh_resolve(domain, "A", config) if a.get("data")]
        aaaa_recs = [a.get("data") for a in doh_resolve(domain, "AAAA", config) if a.get("data")]
        ns_recs = [a.get("data", "").rstrip(".") for a in doh_resolve(domain, "NS", config) if a.get("data")]
        txt_recs = [sanitize_external_text(a.get("data", "").strip('"'), 400) for a in doh_resolve(domain, "TXT", config) if a.get("data")]

        verifications: List[str] = []
        spf_includes: List[str] = []
        spf_vendors: List[str] = []

        for txt in txt_recs:
            low = txt.lower()
            for prefix, label in TXT_VERIFICATION_PREFIXES.items():
                if prefix in low and label not in verifications:
                    verifications.append(label)
            if "v=spf1" in low:
                includes = re.findall(r"(?:include|redirect)[=:]([A-Za-z0-9._-]+)", low)
                spf_includes.extend(includes)
                for inc in includes:
                    for sig, vname in SPF_VENDORS.items():
                        if sig in inc and vname not in spf_vendors:
                            spf_vendors.append(vname)

        tls_info: Dict[str, Any] = {}
        try:
            tls_info = fetch_tls_cert(domain, port=443, sni=domain, timeout=6)
        except Exception:
            tls_info = {}

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            source_url=f"https://dns.google/resolve?name={domain}&type=TXT",
            data={
                "a_records": a_recs[:10],
                "aaaa_records": aaaa_recs[:6],
                "ns_records": ns_recs[:8],
                "verification_providers": verifications,
                "spf_includes": sorted(set(spf_includes)),
                "spf_vendors": spf_vendors,
                "tls_subject": tls_info.get("subject"),
                "tls_issuer": tls_info.get("issuer"),
                "san_domains": tls_info.get("san_domains", []),
                "tls_sha256": tls_info.get("sha256_fingerprint"),
            },
        )
