from __future__ import annotations

from typing import Any, Dict, List

from .audits_binaries_identity import audit_at_jobs, audit_capabilities, audit_ld_preload, audit_passwd, audit_sudoers, audit_suid, audit_writable_path, audit_xdg_autostart
from .audits_scheduling_startup import audit_cron, audit_initd, audit_kernel_modules, audit_rc_local, audit_shell_profiles, audit_systemd, audit_systemd_timers

# ═══════════════════════════════════════════════════════════════
# Audit modules map & menu items
# ═══════════════════════════════════════════════════════════════


AUDIT_MODULES: Dict[str, Any] = {
    "cron":       audit_cron,
    "systemd":    audit_systemd,
    "shell":      audit_shell_profiles,
    "initd":      audit_initd,
    "rclocal":    audit_rc_local,
    "modules":    audit_kernel_modules,
    "suid":       audit_suid,
    "atjobs":     audit_at_jobs,
    "xdg":        audit_xdg_autostart,
    "ldpreload":  audit_ld_preload,
    "passwd":     audit_passwd,
    "sudoers":    audit_sudoers,
    "caps":       audit_capabilities,
    "path":       audit_writable_path,
    "timers":     audit_systemd_timers,
}

MENU_ITEMS = [
    ("1",  "Cron Jobs",              "cron",      "system & user cron tasks"),
    ("2",  "Systemd Services",       "systemd",   "started services, drop-ins, users' units"),
    ("3",  "Shell & SSH",            "shell",     "profile files + authorized_keys"),
    ("4",  "Init.d Scripts",         "initd",     "/etc/init.d legacy scripts"),
    ("5",  "rc.local",               "rclocal",   "/etc/rc.local boot script"),
    ("6",  "Kernel Modules",         "modules",   "loaded + auto-load configs"),
    ("7",  "SUID / SGID",            "suid",      "programs with SUID / SGID rights"),
    ("8",  "At Jobs",                "atjobs",    "jobs waiting for at"),
    ("9",  "XDG Autostart",          "xdg",       "desktop autostart .desktop files"),
    ("10", "LD_PRELOAD",             "ldpreload", "library preload overrides"),
    ("11", "Passwd / Shadow",        "passwd",    "/etc/passwd anomalies + shadow perms"),
    ("12", "Sudoers",                "sudoers",   "NOPASSWD + ALL rules"),
    ("13", "File Capabilities",      "caps",      "getcap -r / (high caps)"),
    ("14", "Writable PATH",          "path",      "world/group-writable PATH entries"),
    ("15", "Full Snapshot",          "full",      "all checks + TXT/JSON/CSV/HTML report"),
    ("16", "Systemd Timers",         "timers",    "timer units + suspicious ExecStart"),
    ("17", "Save Baseline",          "baseline",  "hash snapshot for drift detection"),
    ("18", "Compare Baseline",       "compare",   "diff current vs saved baseline"),
]

def run_all() -> Dict[str, List]:
    """Every module once."""
    found: Dict[str, List] = {}
    for _, _, key, _ in MENU_ITEMS:
        if key in AUDIT_MODULES:
            found.update(AUDIT_MODULES[key]())
    return found
