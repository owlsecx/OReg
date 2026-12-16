from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple
import csv
import json
import platform

from .colours import C, color
from .logging_setup import _log
from .utility import now_iso, now_str, run_cmd

# ═══════════════════════════════════════════════════════════════
# Report writer
# ═══════════════════════════════════════════════════════════════


def save_report(all_findings: Dict[str, List],
                report_dir: str = "oreg_reports") -> Tuple[Path, Path, Path]:
    rd        = Path(report_dir)
    rd.mkdir(parents=True, exist_ok=True)
    ts        = datetime.now().strftime("%Y%m%d_%H%M%S")
    txt_path  = rd / f"oreg_{ts}.txt"
    json_path = rd / f"oreg_{ts}.json"
    csv_path  = rd / f"oreg_{ts}.csv"

    hostname = run_cmd(["hostname"]).strip()
    kernel   = run_cmd(["uname", "-r"]).strip()

    # ── TXT ──────────────────────────────────────────────────
    lines: List[str] = [
        "OReg v1.0  ·  khaled.s.haddad  ·  owlsec.org",
        "=" * 66,
        f"Generated : {now_str()}",
        f"Hostname  : {hostname}",
        f"Kernel    : {kernel}",
        f"Python    : {platform.python_version()}",
        "=" * 66,
        "",
    ]
    total_susp = 0

    for section_name, items in all_findings.items():
        lines.append(f"[ {section_name.upper()} ]")
        lines.append("─" * 64)
        if not items:
            lines.append("  (nothing found)")
        for item in items:
            if "path" in item:
                lines.append(f"  Path   : {item['path']}")
                if item.get("hash", "N/A") != "N/A":
                    lines.append(f"  SHA256 : {item['hash']}")
                susp = item.get("suspicious") or []
                if susp:
                    total_susp += 1
                    lines.append(f"  ALERT  : {', '.join(str(s) for s in susp)}")
                if item.get("preview"):
                    lines.append(f"  Preview: {str(item['preview'])[:240]}")
            elif "service" in item:
                flag = "  ALERT" if item.get("suspicious") else "  OK   "
                lines.append(f"{flag} : {item['service']}")
                if item.get("suspicious"):
                    total_susp += 1
            elif "user" in item:
                lines.append(f"  User   : {item['user']}")
                susp = item.get("suspicious") or []
                if susp:
                    total_susp += 1
                    lines.append(f"  ALERT  : {', '.join(str(s) for s in susp)}")
            elif "type" in item:
                if item["type"] == "loaded":
                    lines.append(f"  Loaded : {item.get('count', 0)}  "
                                 f"Suspicious: {len(item.get('suspicious', []))}")
                    if item.get("suspicious"):
                        total_susp += 1
                        lines.append(f"  ALERT  : {', '.join(item['suspicious'])}")
            lines.append("")
        lines.append("")

    lines += [
        "─" * 66,
        f"Total suspicious findings: {total_susp}",
        "OReg v1.0  ·  khaled.s.haddad  ·  owlsec.org",
    ]
    txt_path.write_text("\n".join(lines), encoding="utf-8")

    # ── JSON ─────────────────────────────────────────────────
    def _clean(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: _clean(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_clean(i) for i in obj]
        if isinstance(obj, (str, int, float, bool)) or obj is None:
            return obj
        return str(obj)

    json_path.write_text(
        json.dumps({
            "tool":      "OReg",
            "version":   "v1.0",
            "generated": now_iso(),
            "hostname":  hostname,
            "kernel":    kernel,
            "total_suspicious": total_susp,
            "findings":  _clean(all_findings),
        }, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    # ── CSV ──────────────────────────────────────────────────
    rows: List[List[str]] = []
    for section_name, items in all_findings.items():
        for item in items:
            susp_val = item.get("suspicious") or []
            rows.append([
                section_name,
                item.get("path") or item.get("service") or item.get("user") or "",
                item.get("hash", ""),
                "YES" if susp_val else "NO",
                "; ".join(str(s) for s in susp_val),
            ])

    with csv_path.open("w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["Section", "Item", "SHA256", "Suspicious", "Details"])
        writer.writerows(rows)

    print()
    print(color(f"  [✔] TXT  → {txt_path}", C.GREEN))
    print(color(f"  [✔] JSON → {json_path}", C.GREEN))
    print(color(f"  [✔] CSV  → {csv_path}", C.GREEN))
    print(color(f"  [!] Total suspicious findings: {total_susp}",
                C.RED + C.BOLD if total_susp else C.GREEN))
    _log.info("Report saved: %s  suspicious=%d", txt_path, total_susp)
    return txt_path, json_path, csv_path
