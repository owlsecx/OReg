from __future__ import annotations

from typing import Any
import os
import sys

# ═══════════════════════════════════════════════════════════════
# Colour support & palette
# ═══════════════════════════════════════════════════════════════


if sys.version_info < (3, 8):
    print("OReg requires Python 3.8 or newer.", file=sys.stderr)
    sys.exit(1)

# ─── Color support detection ─────────────────────────────────
def _supports_color() -> bool:
    if os.getenv("NO_COLOR"):
        return False
    if not hasattr(sys.stdout, "isatty"):
        return False
    return sys.stdout.isatty() or bool(os.getenv("FORCE_COLOR"))

_COLOR_ON = _supports_color()

class C:
    RED     = "\033[91m"        if _COLOR_ON else ""
    GREEN   = "\033[92m"        if _COLOR_ON else ""
    YELLOW  = "\033[93m"        if _COLOR_ON else ""
    CYAN    = "\033[96m"        if _COLOR_ON else ""
    WHITE   = "\033[97m"        if _COLOR_ON else ""
    BOLD    = "\033[1m"         if _COLOR_ON else ""
    RESET   = "\033[0m"         if _COLOR_ON else ""
    MAGENTA = "\033[95m"        if _COLOR_ON else ""
    BLUE    = "\033[94m"        if _COLOR_ON else ""
    DIM     = "\033[2m"         if _COLOR_ON else ""
    ORANGE  = "\033[38;5;208m"  if _COLOR_ON else ""

def color(text: Any, clr: str) -> str:
    return clr + str(text) + C.RESET

SEP = color("─" * 66, C.CYAN)
