from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import hashlib
import os
import subprocess
import sys

from .colours import C, _COLOR_ON, color
from .accepted import apply_accepted
from .indicators import check_content
from .packages import package_state

# ═══════════════════════════════════════════════════════════════
# Utility functions
# ═══════════════════════════════════════════════════════════════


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
        if not os.path.isfile(path):            # a pipe would never end
            return None
        return Path(path).read_text(errors="replace", encoding="utf-8")
    except OSError:
        return None

def clean_env() -> Dict[str, str]:
    """A packaged program changes the library path; other programs must not get it."""
    env = dict(os.environ)
    if hasattr(sys, "_MEIPASS"):
        before = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if before:
            env["LD_LIBRARY_PATH"] = before
    return env

def run_cmd(cmd: List[str], timeout: int = 30) -> str:
    """Run a command, return stdout. Returns empty string on any error."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            env=clean_env(),
            timeout=timeout,
        )
        return result.stdout
    except subprocess.TimeoutExpired as e:
        problem(f"{cmd[0]}: stopped after {timeout} s, its result is not complete")
        done = e.stdout or b""
        return done.decode("utf-8", "replace") if isinstance(done, bytes) else done
    except OSError as e:
        problem(f"{cmd[0]}: {e.strerror or e}")
        return ""

def clear() -> None:
    if _COLOR_ON:
        print("\033[H\033[2J\033[3J", end="", flush=True)

def pause() -> None:
    input(color("\n  [↩] Press Enter to return to main menu…", C.YELLOW))

def now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z")

def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def homes() -> List[Tuple[str, str]]:
    """(user, home) of every account; accounts that share a home once."""
    found, seen = [], set()
    for line in (read_file("/etc/passwd") or "").splitlines():
        parts = line.split(":")
        if len(parts) >= 7 and parts[5] not in ("", "/") and parts[5] not in seen:
            seen.add(parts[5])
            if os.path.isdir(parts[5]):
                found.append((parts[0], parts[5]))
    return found

def files_in(*folders: str) -> List[str]:
    """Regular files directly in these folders."""
    out: List[str] = []
    for folder in folders:
        try:
            out += [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if os.path.isfile(os.path.join(folder, n))]
        except FileNotFoundError:
            continue
        except OSError as e:
            problem(f"{folder}: {e.strerror or e}")
    return out

PROBLEMS: List[str] = []                        # what this run could not look at

def problem(text: str) -> None:
    if text not in PROBLEMS:
        PROBLEMS.append(text)
        print(color(f"  [!] Not checked: {plain(text)}", C.ORANGE))

def plain(text) -> str:
    """Names of files and users may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

def inspect(path: str, cron: bool = False, **more) -> Optional[Dict[str, Any]]:
    """Finding for one file: its hash, and what in it looks like a foothold.
    A file that is exactly as its package delivered it is not suspicious."""
    text = read_file(path)
    if text is None:
        problem(f"{path}: not readable")
        return None
    item: Dict[str, Any] = {"path": path, "hash": sha256_file(path), "suspicious": [], "notes": [], **more}
    hits  = check_content(text, cron)
    state = package_state(path) if hits else None
    if hits and state:
        item["notes"].append("file of an installed package, unchanged")
    else:
        item["suspicious"] += hits
        if hits and state is False:
            item["suspicious"].append("file of a package that was changed")
    return item

def show(item: Dict[str, Any], extra: str = "") -> None:
    """One line, and a line for every reason."""
    apply_accepted(item)
    name = item.get("path") or item.get("name") or ""
    if item["suspicious"]:
        tag = color("[SUSPICIOUS]", C.RED + C.BOLD)
    elif item.get("accepted"):
        tag = color("[ACCEPTED]  ", C.CYAN)
    elif item["notes"]:
        tag = color("[NOTE]      ", C.YELLOW)
    else:
        tag = color("[CLEAN]     ", C.GREEN)
    print(f"  {tag} {color(plain(name), C.WHITE)}{extra}")
    for reason in item["suspicious"]:
        print(color(f"    ↳ {plain(reason)}", C.ORANGE))
    for reason in item.get("accepted", []) + item["notes"]:
        print(color(f"    ↳ {plain(reason)}", C.DIM))
