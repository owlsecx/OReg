from __future__ import annotations

import argparse

from .registry import AUDIT_MODULES

# ═══════════════════════════════════════════════════════════════
# CLI argument parser
# ═══════════════════════════════════════════════════════════════


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="OReg",
        description="OReg v1.0 — Persistence Forensic Tool  (owlsec.org)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument(
        "--audit", metavar="MODULE",
        choices=list(AUDIT_MODULES.keys()),
        help="Run a single audit module and exit\n"
             f"Modules: {', '.join(AUDIT_MODULES.keys())}",
    )
    p.add_argument(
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
        "--version", action="version", version="%(prog)s v1.0",
    )
    p.add_argument(
        "--save-baseline", action="store_true",
        help="After --full, also write oreg_baseline.json",
    )
    p.add_argument(
        "--html", action="store_true",
        help="Also write HTML report",
    )
    return p
