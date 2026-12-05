"""Person / Full-Name OSINT: Cyrillic<->Latin transliteration, handle generation, Interpol/OpenSanctions/Wikidata/ORCID."""

import re
import urllib.parse
from typing import Any, Dict, List

from core.http_client import fetch_json
from core.sanitizer import sanitize_external_text
from tools.base import BaseOSINTTool, ToolResult

CYR_TO_LAT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh",
    "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
    "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "kh", "ц": "ts",
    "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}


def transliterate_ru_en(text: str) -> str:
    out = []
    for ch in text.lower():
        out.append(CYR_TO_LAT.get(ch, ch))
    return "".join(out)


def build_username_candidates(full_name: str) -> List[str]:
    latin = re.sub(r"[^a-z\s]", "", transliterate_ru_en(full_name)).strip()
    parts = [p for p in latin.split() if p]
    if len(parts) < 2:
        return parts
    first, last = parts[0], parts[-1]
    return [
        f"{first}.{last}",
        f"{first}_{last}",
        f"{first}{last}",
        f"{last}.{first}",
        f"{first[0]}{last}",
        f"{first}{last[0]}",
        f"{last}_{first}",
    ]


class PersonNameIntel(BaseOSINTTool):
    name = "person_name_intel"
    category = "person"
    description = "Transliterates names, builds username candidates, and queries Interpol Red Notices, OpenSanctions, Wikidata & ORCID."
    requires_network = True

    def run(self, target: str, config: Dict[str, Any]) -> ToolResult:
        raw_name = target.strip()
        latin_name = transliterate_ru_en(raw_name).title()
        parts = [p for p in re.split(r"\s+", latin_name) if p]
        handles = build_username_candidates(raw_name)

        data: Dict[str, Any] = {
            "raw_name": raw_name,
            "latin_transliteration": latin_name,
            "candidate_usernames": handles,
            "search_dorks": {
                "google_exact": f"https://www.google.com/search?q={urllib.parse.quote(f'\"{raw_name}\"')}",
                "yandex_people": f"https://yandex.ru/search/?text={urllib.parse.quote(f'\"{raw_name}\"')}",
                "linkedin_dork": f"https://www.google.com/search?q={urllib.parse.quote(f'site:linkedin.com/in \"{latin_name}\"')}",
                "documents_pdf": f"https://www.google.com/search?q={urllib.parse.quote(f'\"{raw_name}\" (filetype:pdf OR filetype:docx)')}",
            },
            "public_official_registry_pivots": {
                "interpol_wanted": "https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices",
                "opensanctions": f"https://www.opensanctions.org/search/?q={urllib.parse.quote(latin_name)}",
                "ofac_sanctions": "https://sanctionssearch.ofac.treas.gov/",
                "eu_sanctions_map": "https://www.sanctionsmap.eu/",
                "icij_offshore_leaks": f"https://offshoreleaks.icij.org/search?q={urllib.parse.quote(latin_name)}",
                "occrp_aleph": f"https://aleph.occrp.org/search?q={urllib.parse.quote(latin_name)}",
                "fedsfm_rf": "https://www.fedsfm.ru/documents/terr-list",
                "mvd_wanted": "https://mvd.ru/wanted",
                "fssp_debtors": "https://fssp.gov.ru/iss/ip",
                "fedresurs_bankrot": "https://bankrot.fedresurs.ru/",
                "sudact_courts": f"https://sudact.ru/regular/doc/?regular-txt={urllib.parse.quote(raw_name)}",
                "zachestnyibiznes": f"https://zachestnyibiznes.ru/search?query={urllib.parse.quote(raw_name)}",
                "reestr_zalogov": "https://www.reestr-zalogov.ru/search/index",
            },
        }

        if config.get("offline", False):
            return ToolResult(self.name, self.category, raw_name, "ok", data=data)

        # 1. Wikidata public figure search
        c_wd, wd, _ = fetch_json(
            "https://www.wikidata.org/w/api.php",
            config,
            params={"action": "wbsearchentities", "search": latin_name, "language": "en", "format": "json", "limit": 3},
            timeout=7,
        )
        if c_wd == 200 and isinstance(wd, dict) and wd.get("search"):
            data["wikidata_matches"] = [
                {
                    "id": x.get("id"),
                    "label": sanitize_external_text(x.get("label", ""), 80),
                    "description": sanitize_external_text(x.get("description", ""), 160),
                }
                for x in wd["search"][:3]
            ]

        # 2. OpenSanctions / PEP public check
        c_os, os_d, _ = fetch_json(
            "https://api.opensanctions.org/search/default",
            config,
            params={"q": latin_name, "schema": "Person", "limit": 5},
            timeout=8,
        )
        if c_os == 200 and isinstance(os_d, dict) and os_d.get("results"):
            matches = [
                {
                    "caption": sanitize_external_text(r.get("caption", ""), 100),
                    "datasets": r.get("datasets", [])[:4],
                    "score": round(float(r.get("score", 0)), 2),
                }
                for r in os_d["results"][:5]
                if r.get("score", 0) >= 0.55
            ]
            if matches:
                data["opensanctions_matches"] = matches

        # 3. Interpol Red Notices public API
        if len(parts) >= 2:
            c_in, interp, _ = fetch_json(
                "https://ws-public.interpol.int/notices/v1/red",
                config,
                params={"forename": parts[0], "name": parts[-1], "resultPerPage": 5},
                timeout=8,
            )
            if c_in == 200 and isinstance(interp, dict):
                notices = ((interp.get("_embedded") or {}).get("notices") or [])
                if notices:
                    data["interpol_matches"] = [
                        {
                            "entity_id": n.get("entity_id"),
                            "name": sanitize_external_text(f"{n.get('forename', '')} {n.get('name', '')}", 100),
                            "nationalities": n.get("nationalities"),
                            "date_of_birth": n.get("date_of_birth"),
                        }
                        for n in notices[:5]
                    ]

        # 4. ORCID researcher public registry
        c_or, orcid, _ = fetch_json(
            f"https://pub.orcid.org/v3.0/search/?q={urllib.parse.quote(latin_name)}&rows=3",
            config,
            headers={"Accept": "application/json"},
            timeout=7,
        )
        if c_or == 200 and isinstance(orcid, dict):
            res = orcid.get("result") or []
            if res:
                data["orcid_matches"] = [
                    (r.get("orcid-identifier") or {}).get("path")
                    for r in res[:3]
                    if isinstance(r, dict)
                ]

        # 5. OCCRP Aleph public investigative entities
        c_al, al, _ = fetch_json(
            "https://aleph.occrp.org/api/2/entities",
            config,
            params={"q": latin_name, "filter:schema": "Person", "limit": 5},
            timeout=8,
        )
        if c_al == 200 and isinstance(al, dict) and al.get("results"):
            data["occrp_aleph_matches"] = [
                {
                    "caption": sanitize_external_text(r.get("caption", ""), 100),
                    "collection": sanitize_external_text(((r.get("collection") or {}).get("label") or ""), 80),
                }
                for r in al["results"][:5]
                if isinstance(r, dict)
            ]

        return ToolResult(self.name, self.category, raw_name, "ok", data=data)
