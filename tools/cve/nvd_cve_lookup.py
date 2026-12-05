"""Deep NVD CVE v2 lookup: CVSS v3.1/v3.0/v2 score, severity, attack vector, CWEs, CPEs & references."""

from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult


class NVDCVELookup(BaseOSINTTool):
    name = "cve_nvd_lookup"
    category = "cve"
    description = "Fetches NVD API v2 description, CVSS score/severity/vector, CWE IDs, CPEs, and references."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        cve_id = target.strip().upper()
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        if config.get("offline", False):
            return ToolResult(self.name, self.category, cve_id, "skipped", source_url=url)

        code, payload, err = fetch_json(url, config, timeout=10)
        if code != 200 or not isinstance(payload, dict):
            return ToolResult(self.name, self.category, cve_id, "no_data" if code in (404, 0) else "error", source_url=url, error=err)

        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            return ToolResult(self.name, self.category, cve_id, "no_data", source_url=url)

        cve = vulns[0].get("cve") or {}
        descs = [sanitize_external_text(d.get("value", ""), 500) for d in cve.get("descriptions", []) if d.get("lang") == "en"]

        metrics = cve.get("metrics") or {}
        cvss_summary: Dict[str, Any] = {}
        for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            mlist = metrics.get(mkey) or []
            if mlist and isinstance(mlist[0], dict):
                cd = mlist[0].get("cvssData") or {}
                cvss_summary = {
                    "version": cd.get("version"),
                    "base_score": cd.get("baseScore"),
                    "base_severity": mlist[0].get("baseSeverity") or cd.get("baseSeverity"),
                    "attack_vector": cd.get("attackVector"),
                    "vector_string": cd.get("vectorString"),
                }
                break

        cwes: List[str] = []
        for w in cve.get("weaknesses") or []:
            for wd in w.get("description") or []:
                val = wd.get("value")
                if val and val.startswith("CWE-"):
                    cwes.append(val)

        refs = [r.get("url") for r in (cve.get("references") or [])[:6] if isinstance(r, dict) and r.get("url")]

        return ToolResult(
            self.name,
            self.category,
            cve_id,
            "ok",
            source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            data={
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "vuln_status": cve.get("vulnStatus"),
                "cvss": cvss_summary,
                "cwe_ids": sorted(set(cwes)),
                "description": descs[0] if descs else None,
                "references": refs,
            },
        )
