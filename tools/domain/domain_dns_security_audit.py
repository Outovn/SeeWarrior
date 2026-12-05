"""DNSSEC, DANE/TLSA, MTA-STS, TLS-RPT & enterprise SRV service discovery via DoH."""

from typing import Any, Dict, List

from core.http_client import doh_resolve, fetch_json, fetch_text
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

SRV_SERVICES = [
    ("_sip._tcp", "SIP/VoIP"),
    ("_sips._tcp", "SIP-TLS/VoIP"),
    ("_xmpp-client._tcp", "XMPP Chat"),
    ("_autodiscover._tcp", "Exchange Autodiscover"),
    ("_imap._tcp", "IMAP"),
    ("_submission._tcp", "SMTP Submission"),
    ("_caldav._tcp", "CalDAV"),
    ("_carddav._tcp", "CardDAV"),
]


class DomainDnsSecurityAudit(BaseOSINTTool):
    name = "domain_dnssec_dane_mta_sts"
    category = "domain"
    description = "Audits DNSSEC (AD/DS/DNSKEY), DANE TLSA, MTA-STS policy, TLS-RPT, and hidden SRV VoIP/XMPP/mail endpoints."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        domain = target.strip().lower()
        if config.get("offline", False):
            return ToolResult(self.name, self.category, domain, "skipped")

        # Check DNSSEC AD flag & DS/DNSKEY
        c_dns, dns_payload, _ = fetch_json(
            "https://dns.google/resolve",
            config,
            params={"name": domain, "type": "A"},
            timeout=7,
        )
        dnssec_ad = bool(dns_payload.get("AD")) if c_dns == 200 and isinstance(dns_payload, dict) else False
        has_ds = bool(doh_resolve(domain, "DS", config))
        has_dnskey = bool(doh_resolve(domain, "DNSKEY", config))

        # Check DANE TLSA on port 443
        tlsa = [sanitize_external_text(a.get("data", ""), 140) for a in doh_resolve(f"_443._tcp.{domain}", "TLSA", config)]

        # Check MTA-STS & TLS-RPT
        mta_sts_txt = [sanitize_external_text(a.get("data", "").strip('"'), 160) for a in doh_resolve(f"_mta-sts.{domain}", "TXT", config)]
        tls_rpt_txt = [sanitize_external_text(a.get("data", "").strip('"'), 160) for a in doh_resolve(f"_smtp._tls.{domain}", "TXT", config)]
        mta_sts_policy = None
        if mta_sts_txt:
            c_pol, pol_body, _, _, _ = fetch_text(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", config, timeout=5, max_bytes=4096)
            if c_pol == 200 and "mode:" in pol_body.lower():
                mta_sts_policy = sanitize_external_text(pol_body, 300)

        # Discover SRV services (SIP/VoIP, XMPP, Autodiscover, etc.)
        srv_discovered: Dict[str, List[str]] = {}
        for prefix, label in SRV_SERVICES:
            ans = doh_resolve(f"{prefix}.{domain}", "SRV", config)
            recs = [sanitize_external_text(a.get("data", ""), 120) for a in ans if a.get("data")]
            if recs:
                srv_discovered[label] = recs[:4]

        return ToolResult(
            self.name,
            self.category,
            domain,
            "ok",
            source_url=f"https://dns.google/resolve?name={domain}&type=DNSKEY",
            data={
                "dnssec_validated_ad": dnssec_ad,
                "has_ds_record": has_ds,
                "has_dnskey": has_dnskey,
                "dane_tlsa_443": tlsa,
                "mta_sts_txt": mta_sts_txt,
                "mta_sts_policy": mta_sts_policy,
                "smtp_tls_rpt": tls_rpt_txt,
                "srv_services_discovered": srv_discovered,
            },
        )
