from __future__ import annotations

import sys

from .colours import C, SEP, color
from .utility import clear, pause

# ═══════════════════════════════════════════════════════════════
# Banner, forensic warning & help
# ═══════════════════════════════════════════════════════════════


def banner() -> None:
    clear()
    print(color(r"""
  ██████╗ ██████╗ ███████╗ ██████╗
 ██╔═══██╗██╔══██╗██╔════╝██╔════╝
 ██║   ██║██████╔╝█████╗  ██║  ███╗
 ██║   ██║██╔══██╗██╔══╝  ██║   ██║
 ╚██████╔╝██║  ██║███████╗╚██████╔╝
  ╚═════╝ ╚═╝  ╚═╝╚══════╝ ╚═════╝""", C.CYAN))
    print(color("  OReg", C.MAGENTA) +
          color("  —  Persistence Forensic Tool  v1.0", C.WHITE))
    print(color("  khaled.s.haddad", C.CYAN) +
          color("  ·  owlsec.org", C.CYAN))
    print(SEP)

# ═══════════════════════════════════════════════════════════════
#  FORENSIC WARNING
# ═══════════════════════════════════════════════════════════════

def forensic_warning() -> None:
    print(color("\n" + "═" * 66, C.RED))
    print(color("  *** PERSISTENCE AUDIT WARNING ***", C.RED + C.BOLD))
    print(color(
        "  Scanning: cron, systemd, init.d, rc.local, at jobs,\n"
        "  shell profiles, SSH keys, XDG autostart, LD_PRELOAD,\n"
        "  kernel modules, SUID/SGID, sudoers, capabilities.",
        C.YELLOW))
    print(color(
        "  Suspicious findings require manual verification.\n"
        "  Reports saved to:  oreg_reports/\n"
        "  Audit log:         oreg_forensic.log",
        C.YELLOW))
    print(color("═" * 66, C.RED))
    try:
        input(color("  [»] Press Enter to authorize scan… ", C.WHITE))
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(0)

# ═══════════════════════════════════════════════════════════════
#  HELP
# ═══════════════════════════════════════════════════════════════

def show_help() -> None:
    banner()
    print(color("""
  ╔══════════════════════════════════════════════════════════════╗
  ║                    OReg v1.0 — HELP                          ║
  ╠══════════════════════════════════════════════════════════════╣
  ║                                                              ║
  ║  ┌─ OVERVIEW                                                 ║
  ║  │  OReg audits Linux persistence mechanisms and flags       ║
  ║  │  suspicious backdoor indicators with SHA-256 hashing.     ║
  ║                                                              ║
  ║  ┌─ WHAT IT CHECKS                                           ║
  ║  │   1  System & user cron jobs                              ║
  ║  │   2  Enabled systemd services + unit file scan            ║
  ║  │   3  Shell profile files + SSH authorized_keys            ║
  ║  │   4  /etc/init.d legacy scripts                           ║
  ║  │   5  /etc/rc.local boot script                            ║
  ║  │   6  Loaded kernel modules + auto-load configs            ║
  ║  │   7  SUID/SGID binaries (unknown vs known list)           ║
  ║  │   8  At jobs (/var/spool/at)                              ║
  ║  │   9  XDG autostart entries                                ║
  ║  │  10  LD_PRELOAD / LD_LIBRARY_PATH overrides               ║
  ║  │  11  /etc/passwd & /etc/shadow anomalies                  ║
  ║  │  12  Sudoers & NOPASSWD rules                             ║
  ║  │  13  File capabilities (getcap -r /)                      ║
  ║  │  14  Writable entries in system PATH                      ║
  ║  │  15  Full snapshot — all checks + TXT/JSON/CSV report     ║
  ║                                                              ║
  ║  ┌─ CLI USAGE                                                ║
  ║  │  sudo python3 OReg.py                   — interactive     ║
  ║  │  sudo python3 OReg.py --audit cron      — single module  ║
  ║  │  sudo python3 OReg.py --full            — full snapshot   ║
  ║  │  sudo python3 OReg.py --output /tmp     — report dir     ║
  ║  │  sudo python3 OReg.py --syslog          — syslog output  ║
  ║  │  sudo python3 OReg.py --verbose         — debug output   ║
  ║  │  sudo python3 OReg.py --no-warn         — skip warning   ║
  ║                                                              ║
  ║  ┌─ OUTPUT                                                   ║
  ║  │  Reports saved to:  oreg_reports/                         ║
  ║  │  Audit log:         oreg_forensic.log                     ║
  ║                                                              ║
  ╚══════════════════════════════════════════════════════════════╝
""", C.CYAN))
    pause()
