from __future__ import annotations

from pathlib import Path
from typing import Dict, List
import hashlib
import json
import time

from .colours import C, color
from .utility import _print_finding, check_content, now_iso, now_str, run_cmd, safe_report_dir, safe_report_file

# ═══════════════════════════════════════════════════════════════
# systemd timers / baseline / HTML report
# ═══════════════════════════════════════════════════════════════


def audit_systemd_timers() -> Dict[str, List]:
    """Audit systemd timers (persistence via .timer units)."""
    print(color("\n  [*] Systemd timers …", C.CYAN))
    findings: Dict[str, List] = {"timers": []}
    out = run_cmd(["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"])
    suspicious = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        low = line.lower()
        flags = check_content(line)
        if any(x in low for x in ("/tmp/", "/dev/shm", "curl ", "wget ", "python -c", "bash -c")):
            flags.append("suspicious_timer_command")
        entry = {"raw": line, "suspicious": flags}
        findings["timers"].append(entry)
        if flags:
            suspicious.append(entry)
            _print_finding(line[:80], flags)
    for d in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"):
        dp = Path(d)
        if not dp.is_dir():
            continue
        for unit in dp.glob("*.timer"):
            try:
                text = unit.read_text(errors="ignore")
            except Exception:
                continue
            flags = check_content(text)
            if flags:
                findings["timers"].append({"path": str(unit), "suspicious": flags})
                _print_finding(str(unit), flags)
    print(color(f"  [✔] Timers scanned — {len(suspicious)} suspicious line(s)", C.GREEN))
    return findings


def save_baseline_hashes(all_findings: Dict[str, List], report_dir: str) -> str:
    """Persist SHA256 of each finding path for drift detection."""
    rd = safe_report_dir(report_dir)
    blob = json.dumps(all_findings, sort_keys=True, default=str).encode()
    digest = hashlib.sha256(blob).hexdigest()
    payload = {
        "created": now_iso(),
        "sha256": digest,
        "counts": {k: len(v) if isinstance(v, list) else 0 for k, v in all_findings.items()},
        "paths": sorted({
            str(item.get("path") or item.get("raw") or "")
            for items in all_findings.values() if isinstance(items, list)
            for item in items if isinstance(item, dict)
        }),
    }
    path = safe_report_file(rd, "oreg_baseline.json")
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(color(f"  [✔] Baseline saved → {path}", C.GREEN))
    print(color(f"      sha256={digest}", C.DIM))
    return str(path)


def compare_baseline(all_findings: Dict[str, List], report_dir: str) -> None:
    rd = safe_report_dir(report_dir)
    base = rd / "oreg_baseline.json"
    if not base.is_file():
        print(color("  [!] No baseline — run Full Snapshot then save baseline.", C.ORANGE))
        return
    prev = json.loads(base.read_text(encoding="utf-8"))
    cur_paths = {
        str(item.get("path") or item.get("raw") or "")
        for items in all_findings.values() if isinstance(items, list)
        for item in items if isinstance(item, dict)
    }
    old_paths = set(prev.get("paths") or [])
    added = sorted(cur_paths - old_paths)
    removed = sorted(old_paths - cur_paths)
    print(color("\n  [*] Baseline compare", C.CYAN))
    print(color(f"      added={len(added)}  removed={len(removed)}", C.WHITE))
    for pth in added[:40]:
        print(color("   + ", C.GREEN) + pth[:100])
    for pth in removed[:40]:
        print(color("   - ", C.RED) + pth[:100])
    out = safe_report_file(rd, f"oreg_baseline_diff_{int(time.time())}.json")
    out.write_text(json.dumps({"added": added, "removed": removed,
                               "baseline_sha256": prev.get("sha256")}, indent=2))
    print(color(f"  [✔] Diff → {out}", C.GREEN))


def save_html_report(all_findings: Dict[str, List], report_dir: str) -> str:
    rd = safe_report_dir(report_dir)
    rows = []
    for mod, items in all_findings.items():
        if not isinstance(items, list):
            continue
        for it in items:
            if not isinstance(it, dict):
                continue
            sus = ",".join(str(x) for x in (it.get("suspicious") or it.get("flags") or []))
            path = it.get("path") or it.get("raw") or ""
            rows.append(f"<tr><td>{mod}</td><td>{path}</td><td>{sus}</td></tr>")
    html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>OReg Report</title>
<style>body{{background:#0d1117;color:#e6edf3;font-family:Consolas,monospace;padding:20px}}
h1{{color:#39c5cf}} table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #30363d;padding:6px}} th{{color:#58a6ff}}</style>
</head><body><h1>OReg v1.0 Persistence Report</h1>
<p>{now_str()} — owlsec.org</p>
<table><tr><th>Module</th><th>Path / Raw</th><th>Flags</th></tr>
{''.join(rows) or '<tr><td colspan=3>No findings</td></tr>'}
</table></body></html>"""
    path = safe_report_file(rd, f"oreg_report_{int(time.time())}.html")
    path.write_text(html, encoding="utf-8")
    print(color(f"  [✔] HTML → {path}", C.GREEN))
    return str(path)
