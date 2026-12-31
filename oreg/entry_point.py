from __future__ import annotations

from typing import Any
import signal
import sys

from .accepted import load_accepted
from .banner_help import banner, forensic_warning
from .cli_args import build_arg_parser
from .colours import C, color
from .interrupt import single_interrupt
from .logging_setup import _log, _setup_logging
from .menu import main_menu
from .registry import AUDIT_MODULES, run_all
from .report_writer import save_report, total_suspicious
from .utility import is_root
from .v2_features import compare_baseline, save_baseline_hashes

def _sigterm_handler(signum: int, frame: Any) -> None:
    print(color("\n\n  [!] Terminated (SIGTERM) — owlsec.org  🦉\n", C.YELLOW))
    sys.exit(143)

def main() -> None:
    parser = build_arg_parser()
    args   = parser.parse_args()
    if args.save_baseline and not args.full:
        parser.error("--save-baseline needs --full")
    if args.save_baseline and args.compare_baseline:
        parser.error("--save-baseline would replace what --compare-baseline reads: use one of them")
    if (args.html or args.compare_baseline) and not (args.full or args.audit):
        parser.error("--html and --compare-baseline need --full or --audit")
    if args.accept:
        try:
            load_accepted(args.accept)
        except (OSError, ValueError) as e:
            parser.error(f"--accept {args.accept}: {e}")
    if not is_root():
        print(color("\n  [✘] OReg needs root: crontabs, sudoers and other users' files are closed to you.", C.RED))
        print(color("      Run:  sudo OReg", C.DIM))
        sys.exit(1)
    signal.signal(signal.SIGTERM, _sigterm_handler)
    single_interrupt()
    _setup_logging(log_file=args.log_file, verbose=args.verbose, syslog=args.syslog)

    try:
        if not (args.full or args.audit):
            main_menu(no_warn=args.no_warn, report_dir=args.output)
            return
        if not args.no_warn:
            forensic_warning()
        banner()
        found = run_all() if args.full else AUDIT_MODULES[args.audit]()
        good  = save_report(found, args.output, html=args.html)
        drift = 0
        if args.save_baseline:
            good = save_baseline_hashes(found, args.output) and good
        if args.compare_baseline:
            drift = compare_baseline(found, args.output)
        sys.exit(1 if not good or drift < 0 else 3 if drift or total_suspicious(found) else 0)
    except EOFError:
        print(color("\n\n  [✔] OReg closed. owlsec.org\n", C.CYAN))
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW))
        sys.exit(130)
    except OSError as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        _log.exception("Fatal error")
        sys.exit(1)

if __name__ == "__main__":
    main()
