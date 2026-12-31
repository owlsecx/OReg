from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
import csv
import json
import platform

from .colours import C, color
from .identity import __author__, __version__, __website__
from .logging_setup import _log
from .page import report_page
from .utility import PROBLEMS, now_iso, now_str
# Report writer

def total_suspicious(all_findings: Dict[str, List]) -> int:
    return sum(1 for items in all_findings.values() for i in items if i["suspicious"])

def save_report(all_findings: Dict[str, List], report_dir: str = "oreg_reports", html: bool = True) -> bool:
    """TXT, JSON, CSV and HTML with every finding; False if not saved."""
    total = total_suspicious(all_findings)
    data = {
        "tool":      "OReg",
        "version":   __version__,
        "generated": now_iso(),
        "hostname":  platform.node(),
        "kernel":    platform.release(),
        "total_suspicious": total,
        "not_checked": list(PROBLEMS),
        "findings":  all_findings,
    }
    texts = {"txt": _text(data), "json": json.dumps(data, indent=2, ensure_ascii=False, default=str)}
    if html:
        texts["html"] = report_page(data)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base, n = f"oreg_{stamp}", 1
    print()
    try:
        rd = Path(report_dir)
        rd.mkdir(parents=True, exist_ok=True)
        while (rd / f"{base}.json").exists():
            n += 1
            base = f"oreg_{stamp}_{n}"
        for kind, text in texts.items():
            (rd / f"{base}.{kind}").write_text(text, encoding="utf-8", errors="replace")
        with (rd / f"{base}.csv").open("w", newline="", encoding="utf-8", errors="replace") as cf:
            writer = csv.writer(cf)
            writer.writerow(["Section", "Item", "SHA256", "Suspicious", "Details", "Notes"])
            for section, items in all_findings.items():
                for i in items:
                    writer.writerow([section, i.get("path") or i.get("name", ""), i.get("hash", ""), "YES" if i["suspicious"] else "NO",
                                     "; ".join(i["suspicious"]), "; ".join(i.get("accepted", []) + i["notes"])])
    except OSError as e:
        print(color(f"  [✘] Report not saved: {e}", C.RED))
        _log.error("Report not saved: %s", e)
        return False
    for kind in [*texts, "csv"]:
        print(color(f"  [✔] {kind.upper():<4} → {rd / base}.{kind}", C.GREEN))
    if PROBLEMS:
        print(color(f"  [!] {len(PROBLEMS)} thing(s) could not be checked; the report names them.", C.ORANGE))
    print(color(f"  [!] Total suspicious findings: {total}", C.RED + C.BOLD if total else C.GREEN))
    _log.info("Report saved: %s  suspicious=%d", rd / base, total)
    return True

def _text(data: Dict[str, Any]) -> str:
    lines = [
        f"OReg v{__version__}  ·  {__author__}  ·  {__website__}",
        "=" * 66,
        f"Generated : {now_str()}",
        f"Hostname  : {data['hostname']}",
        f"Kernel    : {data['kernel']}",
        "=" * 66,
        "",
    ]
    lines += [f"  NOT CHECKED: {p}" for p in data["not_checked"]]
    for section, items in data["findings"].items():
        lines += ["", f"[ {section.upper()} ]", "─" * 64]
        if not items:
            lines.append("  (nothing found)")
        for i in items:
            state = "SUSPICIOUS" if i["suspicious"] else "ACCEPTED" if i.get("accepted") else "NOTE" if i["notes"] else "CLEAN"
            lines.append(f"  {state:<10} {i.get('path') or i.get('name', '')}")
            if i.get("hash", "N/A") != "N/A":
                lines.append(f"             SHA256: {i['hash']}")
            lines += [f"             - {reason}" for reason in i["suspicious"] + i.get("accepted", []) + i["notes"]]
    lines += ["", "─" * 66, f"Total suspicious findings: {data['total_suspicious']}"]
    return "\n".join(lines) + "\n"
