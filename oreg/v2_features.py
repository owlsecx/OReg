from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
import json

from .colours import C, color
from .identity import __version__
from .utility import now_iso, plain
# Baseline for drift detection

def _state(all_findings: Dict[str, List]) -> Dict[str, Dict[str, Any]]:
    """Every item with what must stay the same: content, rights, reasons."""
    skip = {"path", "name", "preview", "accepted", "suspicious", "notes"}
    out: Dict[str, Dict[str, Any]] = {}
    for section, items in all_findings.items():
        for i in items:
            if str(i.get("name", "")).startswith("LD_PRELOAD="):
                continue                        # running programs come and go
            entry = {k: v for k, v in i.items() if k not in skip}
            # a reason somebody accepts later is still the same reason
            entry["suspicious"] = sorted(i["suspicious"] + [a.split(": ", 1)[1].rsplit(" (", 1)[0] for a in i.get("accepted", [])])
            out[f"{section}: {i.get('path') or i.get('name', '')}"] = json.loads(json.dumps(entry, default=str))
    return out

def save_baseline_hashes(all_findings: Dict[str, List], report_dir: str) -> bool:
    """Keep the SHA-256 and the rights of every item; an older baseline stays as .old."""
    items = _state(all_findings)
    path  = Path(report_dir) / "oreg_baseline.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            path.replace(path.with_suffix(".old.json"))
        path.write_text(json.dumps({"version": __version__, "created": now_iso(), "items": items}, indent=2, ensure_ascii=False), encoding="utf-8", errors="replace")
    except OSError as e:
        print(color(f"  [✘] Baseline not saved: {e}", C.RED))
        return False
    print(color(f"  [✔] Baseline of {len(items)} items saved → {path}", C.GREEN))
    return True

def compare_baseline(all_findings: Dict[str, List], report_dir: str) -> int:
    """Number of differences to the baseline; -1 if there is none to compare."""
    base = Path(report_dir) / "oreg_baseline.json"
    try:
        prev = json.loads(base.read_text(encoding="utf-8"))
        old, created = prev["items"], prev["created"]
        old.items()
    except FileNotFoundError:
        print(color(f"  [!] No baseline at {base} — save one first.", C.ORANGE))
        return -1
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print(color(f"  [!] {base} is damaged or from a version that kept no hashes — save a new baseline.", C.ORANGE))
        return -1
    now = _state({k: v for k, v in all_findings.items()})
    # sections that did not run now say nothing about their items
    ran = tuple(f"{k}: " for k in all_findings)
    added   = sorted(now.keys() - old.keys())
    removed = sorted(k for k in old.keys() - now.keys() if k.startswith(ran))
    changed = {}
    for k in sorted(now.keys() & old.keys()):
        what = sorted(f for f in old[k].keys() | now[k].keys() if old[k].get(f) != now[k].get(f))
        if what:
            changed[k] = what
    print(color(f"\n  [*] Compared with the baseline of {created[:19].replace('T', ' ')} UTC", C.CYAN))
    print(color(f"      added={len(added)}  removed={len(removed)}  changed={len(changed)}", C.WHITE))
    for sign, tone, names in (("+", C.GREEN, added), ("-", C.RED, removed), ("~", C.ORANGE, [f"{k}  ({', '.join(v)})" for k, v in changed.items()])):
        for name in names:
            print(color(f"   {sign} ", tone) + plain(name))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out, n = base.parent / f"oreg_baseline_diff_{stamp}.json", 1
    while out.exists():
        n += 1
        out = base.parent / f"oreg_baseline_diff_{stamp}_{n}.json"
    try:
        out.write_text(json.dumps({"baseline": created, "added": added, "removed": removed,
                                   "changed": {k: {f: {"before": old[k].get(f), "now": now[k].get(f)} for f in v} for k, v in changed.items()}},
                                  indent=2, ensure_ascii=False), encoding="utf-8", errors="replace")
        print(color(f"  [✔] Diff → {out}", C.GREEN))
    except OSError as e:
        print(color(f"  [✘] Diff not saved: {e}", C.RED))
    return len(added) + len(removed) + len(changed)
