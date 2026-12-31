from __future__ import annotations

import argparse

from .identity import __version__
from .registry import AUDIT_MODULES

# ═══════════════════════════════════════════════════════════════
# CLI argument parser
# ═══════════════════════════════════════════════════════════════


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OReg",
        description=f"OReg v{__version__} — Persistence Forensic Tool  (owlsec.org)",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="Exit code: 0 nothing suspicious, 3 suspicious or changed, 1 error, 2 wrong option.",
    )
    what = p.add_mutually_exclusive_group()
    what.add_argument(
        "--audit", metavar="MODULE",
        choices=list(AUDIT_MODULES.keys()),
        help="Run a single audit module and exit\n"
             f"Modules: {', '.join(AUDIT_MODULES.keys())}",
    )
    what.add_argument(
        "--full", action="store_true",
        help="Run all modules + save TXT/JSON/CSV report",
    )
    p.add_argument(
        "--output", default="oreg_reports", metavar="DIR",
        help="Report output directory (default: oreg_reports)",
    )
    p.add_argument(
        "--log-file", default="oreg_forensic.log", metavar="FILE",
        help="Log file path (default: oreg_forensic.log)",
    )
    p.add_argument(
        "--no-warn", action="store_true",
        help="Skip the forensic authorization warning",
    )
    p.add_argument(
        "--syslog", action="store_true",
        help="Forward events to syslog (/dev/log)",
    )
    p.add_argument(
        "--verbose", action="store_true",
        help="Enable debug logging to stderr",
    )
    p.add_argument(
        "--version", action="version", version=f"%(prog)s v{__version__}",
    )
    p.add_argument(
        "--save-baseline", action="store_true",
        help="With --full: keep hash and rights of every item in\noreg_baseline.json",
    )
    p.add_argument(
        "--compare-baseline", action="store_true",
        help="With --full or --audit: what changed since the baseline",
    )
    p.add_argument(
        "--accept", metavar="FILE",
        help="JSON list of findings that are known and accepted",
    )
    p.add_argument(
        "--html", action="store_true",
        help="Also write HTML report",
    )
    return p
