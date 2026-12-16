# OReg — Persistence Forensic Tool
# Read-only auditor of Linux persistence and privilege-escalation footholds: cron
# (system & user), systemd services and timers, init.d, rc.local, SSH keys and
# shell profiles, kernel modules, SUID/SGID binaries, at jobs, XDG autostart,
# LD_PRELOAD / LD_LIBRARY_PATH, /etc/passwd & shadow anomalies, sudoers, file
# capabilities and writable PATH entries. Flags suspicious indicators, writes
# JSON/CSV/TXT (and HTML) reports, and supports baseline capture/compare for drift
# detection. Interactive menu plus a non-interactive CLI. Requires root; read-only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
