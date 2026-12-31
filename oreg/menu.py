from __future__ import annotations

from typing import Dict, List
import sys
import time

from .banner_help import banner, forensic_warning, show_help
from .colours import C, SEP, color
from .logging_setup import _log
from .registry import AUDIT_MODULES, MENU_ITEMS, run_all
from .report_writer import save_report
from .utility import PROBLEMS, clear, pause
from .v2_features import compare_baseline, save_baseline_hashes

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


def main_menu(no_warn: bool = False, report_dir: str = "oreg_reports") -> None:
    if not no_warn:
        forensic_warning()

    banner()

    while True:
        print()
        for key, name, _, desc in MENU_ITEMS:
            k_c = color(f"[{key}]", C.GREEN if key.isdigit() and int(key) < 15
                        else C.YELLOW)
            n_c = color(name.ljust(18), C.WHITE)
            d_c = color(f"─ {desc}", C.DIM)
            print(f"  {k_c}  {n_c} {d_c}")

        print()
        print(f"  {color('[H]', C.YELLOW)}  {color('Help'.ljust(18), C.YELLOW)} "
              f"{color('─ show this tool help', C.DIM)}")
        print(f"  {color('[X]', C.RED)}  {color('Exit', C.RED)}")
        print()
        print(SEP)

        choice = input(color("\n  [»] Select: ", C.CYAN)).strip().upper()

        all_findings: Dict[str, List] = {}
        PROBLEMS.clear()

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
                all_findings = run_all()
                save_report(all_findings, report_dir)

            elif choice == "17":
                print(color("\n  [*] Collecting findings for baseline …", C.YELLOW))
                all_findings = run_all()
                save_baseline_hashes(all_findings, report_dir)

            elif choice == "18":
                print(color("\n  [*] Collecting findings for compare …", C.YELLOW))
                all_findings = run_all()
                compare_baseline(all_findings, report_dir)

            else:
                fn = AUDIT_MODULES.get(next((mod for key, _, mod, _ in MENU_ITEMS if key == choice), ""))
                if fn:
                    all_findings = fn()
                    ask = input(color("\n  [?] Save report (TXT/JSON/CSV/HTML)? [y/N]: ", C.YELLOW))
                    if ask.strip().lower() in ("y", "yes"):
                        save_report(all_findings, report_dir)
                else:
                    print(color("  [!] Invalid choice.", C.ORANGE))
                    time.sleep(0.5)
                    banner()
                    continue

        except KeyboardInterrupt:
            print(color("\n  [!] Interrupted.", C.YELLOW))
        except OSError as e:
            print(color(f"\n  [✘] Error: {e}", C.RED))
            _log.exception("Menu error: %s", e)

        pause()
        banner()
