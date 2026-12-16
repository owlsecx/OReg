from __future__ import annotations

import signal
import sys
from typing import Any, Dict, List

from .colours import C, color
from .logging_setup import _log, _setup_logging
from .utility import is_root, safe_report_dir
from .banner_help import banner, forensic_warning
from .registry import AUDIT_MODULES, MENU_ITEMS
from .report_writer import save_report
from .v2_features import save_baseline_hashes, save_html_report
from .menu import main_menu
from .cli_args import build_arg_parser


def _sigterm_handler(signum: int, frame: Any) -> None:
    print(color("\n\n  [!] Terminated (SIGTERM) — owlsec.org  🦉\n", C.YELLOW))
    sys.exit(0)


def main() -> None:
    signal.signal(signal.SIGTERM, _sigterm_handler)
    signal.signal(
        signal.SIGINT,
        lambda s, f: (
            print(color("\n\n  [!] Interrupted — owlsec.org  🦉\n", C.YELLOW)),
            sys.exit(0),
        ),
    )

    _parser = build_arg_parser()
    _args   = _parser.parse_args()

    _setup_logging(
        log_file=_args.log_file,
        verbose=_args.verbose,
        syslog=_args.syslog,
    )

    REPORT_DIR = safe_report_dir(_args.output)

    try:
        if _args.full:
            if not is_root():
                print(color("\n  [✘] Root required.", C.RED))
                sys.exit(1)
            if not _args.no_warn:
                forensic_warning()
            banner()
            all_f: Dict[str, List] = {}
            for key, _, mod_key, _ in MENU_ITEMS[:-1]:
                fn = AUDIT_MODULES.get(mod_key)
                if fn:
                    all_f.update(fn())
            save_report(all_f, _args.output)
            if getattr(_args, "html", False):
                save_html_report(all_f, _args.output)
            if getattr(_args, "save_baseline", False):
                save_baseline_hashes(all_f, _args.output)

        elif _args.audit:
            if not is_root():
                print(color("\n  [✘] Root required.", C.RED))
                sys.exit(1)
            if not _args.no_warn:
                forensic_warning()
            banner()
            fn = AUDIT_MODULES[_args.audit]
            result = fn()
            # Single-module report
            save_report(result, _args.output)

        else:
            main_menu(no_warn=_args.no_warn, report_dir=_args.output)

    except KeyboardInterrupt:
        print(color("\n\n  [✔] Terminated — owlsec.org  🦉\n", C.YELLOW))
    except SystemExit as e:
        sys.exit(e.code if isinstance(e.code, int) else 0)
    except Exception as e:
        print(color(f"\n  [✘] Fatal error: {e}", C.RED))
        _log.exception("Fatal error")
        sys.exit(1)


if __name__ == "__main__":
    main()
