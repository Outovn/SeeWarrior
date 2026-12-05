from pathlib import Path
from typing import List


def load_site_pivots(category: str, target: str, sites_dir: Path | None = None) -> List[str]:
    base = sites_dir or (Path(__file__).resolve().parent.parent / "sites")
    file_path = base / f"{category}.txt"
    if not file_path.exists():
        return []

    clean_target = target.split(":", 1)[-1] if ":" in target and category == "social" else target
    urls: List[str] = []
    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        urls.append(line.replace("{target}", clean_target))
    return urls
