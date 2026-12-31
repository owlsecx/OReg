from __future__ import annotations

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
          color("  —  Persistence Forensic Tool  v2.0.0", C.WHITE))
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
    input(color("  [»] Press Enter to authorize scan… ", C.WHITE))

# ═══════════════════════════════════════════════════════════════
#  HELP
# ═══════════════════════════════════════════════════════════════

def show_help() -> None:
    banner()
    print(color("""
  ╔══════════════════════════════════════════════════════════════╗
  ║                    OReg v2.0.0 — HELP                        ║
  ╠══════════════════════════════════════════════════════════════╣
  ║                                                              ║
  ║  ┌─ OVERVIEW                                                 ║
  ║  │  OReg audits Linux persistence mechanisms and flags       ║
  ║  │  suspicious backdoor indicators with SHA-256 hashing.     ║
  ║                                                              ║
  ║  ┌─ WHAT IT CHECKS                                           ║
  ║  │   1  System & user cron jobs                              ║
  ║  │   2  Systemd services, drop-ins and units of users        ║
  ║  │   3  Shell profile files + SSH authorized_keys            ║
  ║  │   4  /etc/init.d legacy scripts                           ║
  ║  │   5  /etc/rc.local boot script                            ║
  ║  │   6  Loaded kernel modules + auto-load configs            ║
  ║  │   7  SUID/SGID programs on all local disks                ║
  ║  │   8  At jobs (/var/spool/at)                              ║
  ║  │   9  XDG autostart entries                                ║
  ║  │  10  ld.so.preload, library paths, LD_PRELOAD in use      ║
  ║  │  11  /etc/passwd & /etc/shadow anomalies                  ║
  ║  │  12  Sudoers & NOPASSWD rules                             ║
  ║  │  13  File capabilities (getcap -r /)                      ║
  ║  │  14  Writable entries in system PATH                      ║
  ║  │  15  Full snapshot — all checks + TXT/JSON/CSV/HTML       ║
  ║  │  16  Systemd timers and what they start                   ║
  ║  │  17  Save baseline: hash and rights of every item         ║
  ║  │  18  Compare baseline: added, removed, changed            ║
  ║                                                              ║
  ║  ┌─ RESULTS                                                  ║
  ║  │  SUSPICIOUS  looks like a foothold                        ║
  ║  │  NOTE        worth knowing, not counted                   ║
  ║  │  Files exactly as their Debian package delivered them     ║
  ║  │  are not suspicious. Known findings: --accept FILE.       ║
  ║                                                              ║
  ║  ┌─ CLI USAGE                                                ║
  ║  │  sudo OReg                   interactive                  ║
  ║  │  sudo OReg --audit cron      single module                ║
  ║  │  sudo OReg --full            all modules                  ║
  ║  │  sudo OReg --full --compare-baseline                      ║
  ║  │  --output DIR  --html  --accept FILE  --save-baseline     ║
  ║  │  --log-file FILE  --syslog  --verbose  --no-warn          ║
  ║  │  Exit code: 0 nothing suspicious, 3 suspicious or         ║
  ║  │  changed, 1 error, 2 wrong option                         ║
  ║                                                              ║
  ║  ┌─ OUTPUT                                                   ║
  ║  │  Reports saved to:  oreg_reports/                         ║
  ║  │  Audit log:         oreg_forensic.log                     ║
  ║                                                              ║
  ╚══════════════════════════════════════════════════════════════╝
""", C.CYAN))
    pause()
