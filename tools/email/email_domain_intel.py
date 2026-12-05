"""Deep email domain intelligence: provider fingerprinting, DKIM/DMARC/BIMI, disposable & relay check."""

from typing import Any, Dict, List

from core.http_client import doh_resolve
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

DISPOSABLE_OR_TEMP = {
    "mailinator.com", "guerrillamail.com", "guerrillamail.org", "guerrillamail.net",
    "10minutemail.com", "10minutemail.net", "temp-mail.org", "tempmail.com", "tempmailo.com",
    "yopmail.com", "yopmail.fr", "trashmail.com", "getnada.com", "sharklasers.com",
    "dispostable.com", "maildrop.cc", "throwawaymail.com", "fakeinbox.com", "mintemail.com",
    "mohmal.com", "mailnesia.com", "burnermail.io", "inboxkitten.com", "emailondeck.com",
    "tempail.com", "moakt.com", "tmail.ws", "dropmail.me", "tmpmail.org", "tmpmail.net",
}

PRIVACY_RELAY_DOMAINS = {
    "duck.com", "privaterelay.appleid.com", "mozmail.com", "relay.firefox.com",
    "simplelogin.co", "simplelogin.com", "aleeas.com", "slmail.me", "passmail.net",
    "passinbox.com", "addy.io", "anonaddy.com", "anonaddy.me", "33mail.com",
}

FREE_WEBMAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me",
    "tutanota.com", "tuta.io", "tuta.com", "yandex.ru", "yandex.com", "ya.ru",
    "mail.ru", "bk.ru", "inbox.ru", "list.ru", "rambler.ru", "gmx.com", "gmx.de",
    "web.de", "aol.com", "zoho.com", "fastmail.com", "hey.com",
}

MX_PROVIDERS = [
    ("aspmx.l.google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace"),
    ("protection.outlook.com", "Microsoft 365 / Exchange Online"),
    ("protonmail.ch", "Proton Mail"),
    ("messagingengine.com", "Fastmail"),
    ("zoho.", "Zoho Mail"),
    ("yandex.", "Yandex 360 / Mail"),
    ("mail.ru", "VK WorkSpace / Mail.ru"),
    ("pphosted.com", "Proofpoint"),
    ("mimecast.com", "Mimecast"),
    ("iphmx.com", "Cisco IronPort"),
    ("yahoodns.net", "Yahoo Mail"),
    ("icloud.com", "Apple iCloud Mail"),
    ("amazonses.com", "Amazon SES"),
    ("mailgun.org", "Mailgun"),
    ("sendgrid.net", "SendGrid"),
    ("cloudflare.net", "Cloudflare Email Routing"),
]

COMMON_DKIM_SELECTORS = ["google", "selector1", "selector2", "protonmail", "k1", "s1", "s2", "mail", "default"]


class EmailDomainRiskAndProvider(BaseOSINTTool):
    name = "email_domain_risk_and_provider"
    category = "email"
    description = "Identifies mail provider via MX, checks SPF/DMARC/DKIM/BIMI, and flags relays/disposables."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        email = target.strip().lower()
        if "@" not in email:
            return ToolResult(self.name, self.category, email, "error", error="Missing '@'.")
        local, domain = email.split("@", 1)

        domain_class = "custom_corporate_or_personal"
        if domain in DISPOSABLE_OR_TEMP:
            domain_class = "disposable"
        elif domain in PRIVACY_RELAY_DOMAINS:
            domain_class = "privacy_relay"
        elif domain in FREE_WEBMAIL:
            domain_class = "free_webmail"

        role_account = local.split("+", 1)[0] in {
            "admin", "info", "support", "sales", "contact", "abuse", "security",
            "noc", "postmaster", "billing", "hr", "jobs", "press", "noreply",
        }

        if config.get("offline", False):
            return ToolResult(
                self.name,
                self.category,
                email,
                "ok",
                data={
                    "domain_classification": domain_class,
                    "is_disposable_domain": domain in DISPOSABLE_OR_TEMP,
                    "is_privacy_relay": domain in PRIVACY_RELAY_DOMAINS,
                    "is_role_based_address": role_account,
                },
            )

        mx_ans = doh_resolve(domain, "MX", config)
        mx_hosts = [sanitize_external_text(a.get("data", ""), 140) for a in mx_ans if a.get("data")]
        mx_blob = " ".join(mx_hosts).lower()

        provider = "Self-hosted / Unknown"
        for sig, label in MX_PROVIDERS:
            if sig in mx_blob:
                provider = label
                break

        txt_ans = doh_resolve(domain, "TXT", config)
        spf = [sanitize_external_text(a.get("data", ""), 300) for a in txt_ans if "v=spf1" in str(a.get("data", "")).lower()]

        dmarc_ans = doh_resolve(f"_dmarc.{domain}", "TXT", config)
        dmarc = [sanitize_external_text(a.get("data", ""), 300) for a in dmarc_ans if "v=dmarc1" in str(a.get("data", "")).lower()]

        bimi_ans = doh_resolve(f"default._bimi.{domain}", "TXT", config)
        bimi = [sanitize_external_text(a.get("data", ""), 300) for a in bimi_ans if "v=bimi1" in str(a.get("data", "")).lower()]

        active_dkim: List[str] = []
        if domain_class == "custom_corporate_or_personal":
            for sel in COMMON_DKIM_SELECTORS[:6]:
                if doh_resolve(f"{sel}._domainkey.{domain}", "TXT", config):
                    active_dkim.append(sel)

        return ToolResult(
            self.name,
            self.category,
            email,
            "ok",
            source_url=f"https://dns.google/resolve?name={domain}&type=MX",
            data={
                "domain_classification": domain_class,
                "is_disposable_domain": domain in DISPOSABLE_OR_TEMP,
                "is_privacy_relay": domain in PRIVACY_RELAY_DOMAINS,
                "is_role_based_address": role_account,
                "mail_provider": provider,
                "mx_records": mx_hosts[:8],
                "spf_record": spf[0] if spf else None,
                "dmarc_record": dmarc[0] if dmarc else None,
                "bimi_record": bimi[0] if bimi else None,
                "detected_dkim_selectors": active_dkim,
                "can_receive_mail": bool(mx_hosts),
            },
        )
