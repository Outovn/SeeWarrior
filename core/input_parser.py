import re
from typing import Dict, List, Tuple

LABEL_MAP: Dict[str, Tuple[str, str]] = {
    "number": ("number", ""), "phone": ("number", ""), "номер": ("number", ""), "телефон": ("number", ""),
    "ip": ("ip", ""), "айпи": ("ip", ""),
    "domain": ("domain", ""), "домен": ("domain", ""), "сайт": ("domain", ""),
    "email": ("email", ""), "почта": ("email", ""), "e-mail": ("email", ""),
    "username": ("username", ""), "юзернейм": ("username", ""), "ник": ("username", ""), "nick": ("username", ""),
    "person": ("person", ""), "name": ("person", ""), "fullname": ("person", ""), "full name": ("person", ""),
    "фио": ("person", ""), "имя": ("person", ""), "человек": ("person", ""),
    "crypto": ("crypto", ""), "wallet": ("crypto", ""), "крипта": ("crypto", ""), "кошелек": ("crypto", ""),
    "file": ("file", ""), "photo": ("file", ""), "файл": ("file", ""), "фото": ("file", ""),
    "mac": ("mac", ""), "мак": ("mac", ""),
    "hash": ("hash", ""), "хэш": ("hash", ""),
    "url": ("url", ""), "ссылка": ("url", ""),
    "asn": ("asn", ""),
    "cve": ("cve", ""),
    "company": ("company", ""), "компания": ("company", ""), "org": ("company", ""), "организация": ("company", ""),
    "bin": ("bin", ""), "бин": ("bin", ""),
    "gps": ("gps", ""), "coords": ("gps", ""), "координаты": ("gps", ""),
    "vin": ("vin", ""), "вин": ("vin", ""),
    "flight": ("flight", ""), "icao": ("flight", ""), "рейс": ("flight", ""),
    "vessel": ("vessel", ""), "mmsi": ("vessel", ""), "судно": ("vessel", ""),
    "telegram": ("social", "telegram"), "telegram username": ("social", "telegram"),
    "юзернейм телеграм": ("social", "telegram"), "телеграм": ("social", "telegram"), "tg": ("social", "telegram"),
    "tiktok": ("social", "tiktok"), "тикток": ("social", "tiktok"),
    "instagram": ("social", "instagram"), "инстаграм": ("social", "instagram"),
    "twitter": ("social", "x"), "x": ("social", "x"),
    "vk": ("social", "vk"), "вк": ("social", "vk"),
    "youtube": ("social", "youtube"), "ютуб": ("social", "youtube"),
    "bluesky": ("social", "bluesky"), "bsky": ("social", "bluesky"),
    "mastodon": ("social", "mastodon"),
    "reddit": ("social", "reddit"),
}


def parse_target_block(raw_text: str) -> List[Dict[str, str]]:
    tasks: List[Dict[str, str]] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            label_raw, value_raw = line.split(":", 1)
            label = re.sub(r"\s+", " ", label_raw.strip().lower())
            val = value_raw.strip()
            if not val:
                continue
            if label in LABEL_MAP:
                cat, platform = LABEL_MAP[label]
                if cat == "social" and val.lower().startswith(("https://t.me/", "http://t.me/", "t.me/")):
                    val = val.split("t.me/", 1)[-1].split("/", 1)[0].split("?", 1)[0]
                formatted = f"{platform}:{val.lstrip('@')}" if platform else val
                tasks.append({"category": cat, "target": formatted, "raw_label": label_raw.strip()})
                if cat == "social":
                    tasks.append({"category": "username", "target": val.lstrip("@"), "raw_label": label_raw.strip()})
                continue
        tasks.append({"category": "", "target": line, "raw_label": "auto"})
    return tasks
