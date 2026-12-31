from __future__ import annotations

from typing import Any, Dict

from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity import __author__, __version__, __website__

def report_page(data: Dict[str, Any]) -> str:
    """The whole report as a self-contained page; every text is escaped."""
    items = [(section, i) for section, rows in data["findings"].items() for i in rows]
    noted = sum(1 for _, i in items if i["notes"] and not i["suspicious"])
    body  = html_tiles([("Suspicious", data["total_suspicious"], ""), ("Notes", noted, ""), ("Accepted", sum(1 for _, i in items if i.get("accepted")), ""), ("Checked", len(items), "")])
    if data["not_checked"]:
        body += "<h2>Not checked</h2>" + html_table(["What"], [[p] for p in data["not_checked"]])
    body += "<h2>Findings</h2>" + html_search("Filter by section, path or reason…")
    rows = []
    order = {"suspicious": 0, "note": 1, "accepted": 2, "clean": 3}
    for section, i in items:
        state = "suspicious" if i["suspicious"] else "accepted" if i.get("accepted") else "note" if i["notes"] else "clean"
        rows.append((order[state], [(html_chip(state, {"suspicious": "high", "note": "medium", "accepted": "info", "clean": "low"}[state]), ""), section,
                                    i.get("path") or i.get("name", ""), "; ".join(i["suspicious"] + i.get("accepted", []) + i["notes"]), i.get("hash", "")]))
    body += html_table(["Status", "Section", "Item", "Reason", "SHA-256"], [r for _, r in sorted(rows, key=lambda r: r[0])], True)
    return html_page("OReg", __version__, f"{__author__} · {__website__}", "Persistence report",
                     [("Host", data["hostname"]), ("Kernel", data["kernel"]), ("Time", data["generated"][:19].replace("T", " ") + " UTC")], body)
