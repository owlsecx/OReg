from __future__ import annotations

from typing import List
import logging.handlers
import sys

from .colours import C, color

# ═══════════════════════════════════════════════════════════════
# Logging
# ═══════════════════════════════════════════════════════════════


_log = logging.getLogger("OReg")

def _setup_logging(log_file: str = "oreg_forensic.log",
                   verbose: bool = False,
                   syslog: bool = False) -> None:
    handlers: List[logging.Handler] = []

    # File handler — always on
    try:
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter(
            "%(asctime)s | %(levelname)-7s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        handlers.append(fh)
    except OSError as e:
        print(color(f"  [!] Cannot open log file {log_file}: {e}", C.ORANGE))

    # Syslog handler
    if syslog:
        try:
            sh = logging.handlers.SysLogHandler(address="/dev/log")
            sh.setFormatter(logging.Formatter("OReg[%(process)d]: %(levelname)s %(message)s"))
            handlers.append(sh)
        except OSError as e:
            print(color(f"  [!] Cannot reach syslog: {e}", C.ORANGE))

    # Stderr handler in verbose mode
    if verbose:
        vh = logging.StreamHandler(sys.stderr)
        vh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-5s %(message)s",
                                          datefmt="%H:%M:%S"))
        handlers.append(vh)

    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        handlers=handlers or [logging.NullHandler()],
    )
