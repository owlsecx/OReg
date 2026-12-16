from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional
import hashlib
import os
import subprocess

from .colours import C, _COLOR_ON, color
from .indicators import KNOWN_SUID, SUSP_KEYWORDS, SUSP_MODULES

# ═══════════════════════════════════════════════════════════════
# Utility functions
# ═══════════════════════════════════════════════════════════════


def safe_report_dir(path: str) -> Path:
    p = Path(path).expanduser().resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p

def safe_report_file(report_dir: Path, name: str) -> Path:
    clean = Path(str(name)).name
    if not clean or clean in (".", ".."):
        raise ValueError(f"Unsafe report name: {name!r}")
    out = (report_dir / clean).resolve()
    base = report_dir.resolve()
    if out != base and not str(out).startswith(str(base) + os.sep):
        raise ValueError("Path escape blocked")
    return out

def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False

def sha256_file(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return "N/A"

def read_file(path: str) -> Optional[str]:
    """Read a text file safely; return None on failure."""
    try:
        return Path(path).read_text(errors="ignore", encoding="utf-8")
    except OSError:
        return None

def run_cmd(cmd: List[str], timeout: int = 30) -> str:
    """Run a command, return stdout. Returns empty string on any error."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError,
            PermissionError, OSError):
        return ""

def clear() -> None:
    if _COLOR_ON:
        os.system("cls" if os.name == "nt" else "clear")

def pause() -> None:
    try:
        input(color("\n  [↩] Press Enter to return to main menu…", C.YELLOW))
    except (EOFError, KeyboardInterrupt):
        pass

def now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z")

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def check_content(text: str) -> List[str]:
    low   = text.lower()
    found = {kw for kw in SUSP_KEYWORDS if kw.lower() in low}
    return sorted(found)

def check_modules(names: List[str]) -> List[str]:
    found = {n for n in names
             for s in SUSP_MODULES if s.lower() in n.lower()}
    return sorted(found)

def _status_tag(susp: List[str]) -> str:
    if susp:
        return color("[SUSPICIOUS]", C.RED + C.BOLD)
    return color("[CLEAN]    ", C.GREEN)

def _print_finding(path: str, susp: List[str], extra: str = "") -> None:
    tag = _status_tag(susp)
    print(f"  {tag} {color(path, C.WHITE)}{extra}")
    if susp:
        kw_str = ", ".join(susp[:6])
        if len(susp) > 6:
            kw_str += f"  (+{len(susp) - 6} more)"
        print(color(f"    ↳ Keywords: {kw_str}", C.ORANGE))

def _is_known_suid(path: str) -> bool:
    if path in KNOWN_SUID:
        return True
    # snap prefix match
    if path.startswith("/snap/"):
        return True
    return False
