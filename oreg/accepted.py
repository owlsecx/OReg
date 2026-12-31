from __future__ import annotations

from datetime import date
from fnmatch import fnmatchcase
from typing import Any, Dict, List
import json
# Findings somebody has looked at

_ACCEPTED: List[Dict[str, str]] = []

def load_accepted(path: str) -> None:
    """[{"item": "/etc/cron.d/backup", "finding": "*", "reason": "…",
    "expires": "2027-06-30"}] - item and finding may use * and ?."""
    with open(path, encoding="utf-8-sig") as f:
        entries = json.load(f)
    if not isinstance(entries, list):
        raise ValueError("a list of entries is expected")
    for n, e in enumerate(entries, 1):
        if not isinstance(e, dict) or not isinstance(e.get("item"), str) or not str(e.get("reason", "")).strip():
            raise ValueError(f"entry {n} needs \"item\" and \"reason\"")
        if e.get("expires") and date.fromisoformat(str(e["expires"])) < date.today():
            continue
        _ACCEPTED.append({"item": e["item"], "finding": str(e.get("finding", "*")), "reason": str(e["reason"])})

def apply_accepted(item: Dict[str, Any]) -> None:
    """Accepted reasons no longer count, but stay in the report."""
    name = str(item.get("path") or item.get("name") or "")
    left = []
    for reason in item["suspicious"]:
        entry = next((e for e in _ACCEPTED if fnmatchcase(name, e["item"]) and fnmatchcase(reason, e["finding"])), None)
        if entry is None:
            left.append(reason)
        else:
            item.setdefault("accepted", []).append(f"accepted: {reason} ({entry['reason']})")
    item["suspicious"] = left
