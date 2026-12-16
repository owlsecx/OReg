from __future__ import annotations

from typing import Dict, List
import sys
import time

from .banner_help import banner, forensic_warning, show_help
from .colours import C, SEP, color
from .logging_setup import _log
from .registry import AUDIT_MODULES, MENU_ITEMS
from .report_writer import save_report
from .utility import clear, is_root, pause, safe_report_dir
from .v2_features import compare_baseline, save_baseline_hashes, save_html_report

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


def main_menu(no_warn: bool = False, report_dir: str = "oreg_reports") -> None:
    if not is_root():
        print(color("\n  [✘] OReg requires root privileges.", C.RED))
        print(color("      Run:  sudo python3 OReg.py", C.DIM))
        sys.exit(1)

    if not no_warn:
        forensic_warning()

    banner()
    REPORT_DIR = safe_report_dir(report_dir)

    while True:
        print()
        for key, name, _, desc in MENU_ITEMS:
            k_c = color(f"[{key}]", C.GREEN if key.isdigit() and int(key) < 15
                        else C.YELLOW)
            n_c = color(name, C.WHITE)
            d_c = color(f"─ {desc}", C.DIM)
            print(f"  {k_c}  {n_c:<26} {d_c}")

        print()
        print(f"  {color('[H]', C.YELLOW)}  {color('Help', C.YELLOW):<26} "
              f"{color('─ show this tool help', C.DIM)}")
        print(f"  {color('[X]', C.RED)}  {color('Exit', C.RED)}")
        print()
        print(SEP)

        try:
            choice = input(color("\n  [»] Select: ", C.CYAN)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            print(color("\n\n  [✔] OReg closed. owlsec.org\n", C.CYAN))
            sys.exit(0)

        all_findings: Dict[str, List] = {}

        try:
            if choice in ("X", "Q", "0"):
                clear()
                print(color("\n  [✔] OReg closed. owlsec.org\n", C.CYAN))
                sys.exit(0)

            elif choice == "H":
                show_help()
                banner()
                continue

            elif choice == "15":
                print(color("\n  [*] Running full persistence audit …", C.YELLOW))
                for key, _, mod_key, _ in MENU_ITEMS:
                    if mod_key in ("full", "baseline", "compare"):
                        continue
                    fn = AUDIT_MODULES.get(mod_key)
                    if fn:
                        all_findings.update(fn())
                save_report(all_findings, str(REPORT_DIR))
                save_html_report(all_findings, str(REPORT_DIR))

            elif choice == "17":
                print(color("\n  [*] Collecting findings for baseline …", C.YELLOW))
                for key, _, mod_key, _ in MENU_ITEMS:
                    if mod_key in ("full", "baseline", "compare"):
                        continue
                    fn = AUDIT_MODULES.get(mod_key)
                    if fn:
                        all_findings.update(fn())
                save_baseline_hashes(all_findings, str(REPORT_DIR))

            elif choice == "18":
                print(color("\n  [*] Collecting findings for compare …", C.YELLOW))
                for key, _, mod_key, _ in MENU_ITEMS:
                    if mod_key in ("full", "baseline", "compare"):
                        continue
                    fn = AUDIT_MODULES.get(mod_key)
                    if fn:
                        all_findings.update(fn())
                compare_baseline(all_findings, str(REPORT_DIR))

            else:
                fn = None
                for key, _, mod_key, _ in MENU_ITEMS:
                    if key == choice:
                        fn = AUDIT_MODULES.get(mod_key)
                        break
                if fn:
                    all_findings.update(fn())
                else:
                    print(color("  [!] Invalid choice.", C.ORANGE))
                    time.sleep(0.5)
                    banner()
                    continue

        except KeyboardInterrupt:
            print(color("\n  [!] Interrupted.", C.YELLOW))
        except PermissionError as e:
            print(color(f"\n  [✘] Permission denied: {e}", C.RED))
            _log.error("Permission denied: %s", e)
        except Exception as e:
            print(color(f"\n  [✘] Error: {e}", C.RED))
            _log.exception("Menu error: %s", e)

        pause()
        banner()
