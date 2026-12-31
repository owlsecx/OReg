from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import os
import re

from .colours import C, color
from .indicators import check_modules
from .logging_setup import _log
from .utility import files_in, homes, inspect, problem, read_file, sha256_file, show
# Audits — cron / systemd / shell+ssh / init.d / rc.local / kmod / timers

def title(text: str) -> None:
    print()
    print(color(f"  ┌─ {text}", C.YELLOW + C.BOLD))

def collect(paths: List[str], nothing: str, cron: bool = False) -> List[Dict[str, Any]]:
    """Inspect and show these files."""
    findings = []
    for path in paths:
        item = inspect(path, cron)
        if item:
            show(item)
            findings.append(item)
    if not findings:
        print(color(f"  [*] {nothing}", C.DIM))
    return findings

def audit_cron() -> Dict[str, List]:
    title("SYSTEM CRON JOBS")
    tables = [p for p in ("/etc/crontab", "/etc/anacrontab") if os.path.isfile(p)] + files_in("/etc/cron.d")
    findings = collect(tables, "No system cron tables found.", cron=True)
    findings += collect(files_in(*(f"/etc/cron.{n}" for n in ("hourly", "daily", "weekly", "monthly", "yearly"))), "No scripts in /etc/cron.*.")
    title("USER CRONTABS")
    users = collect(files_in("/var/spool/cron/crontabs", "/var/spool/cron"), "No user crontabs found.", cron=True)
    for item in users:
        item["user"] = os.path.basename(item["path"])
    _log.info("Cron audit: %d system, %d user", len(findings), len(users))
    return {"System Cron": findings, "User Crontabs": users}
#  2 — SYSTEMD AUDIT

UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system")

def _unit(name: str, folders) -> str:
    """File of a unit; for an instance (a@b.service) the file of its template."""
    template = re.sub(r"@[^@]*\.", "@.", name)
    return next((p for n in dict.fromkeys((name, template)) for d in folders if os.path.isfile(p := f"{d}/{n}")), "")

def _dropins(name: str, folders) -> List[str]:
    """x.service.d/*.conf changes a unit without touching its file."""
    template = re.sub(r"@[^@]*\.", "@.", name)
    return [p for d in folders for n in dict.fromkeys((name, template)) for p in files_in(f"{d}/{n}.d") if p.endswith(".conf")]

def _names(folders, kind: str, own) -> Set[str]:
    """Units that something starts (links in .wants / .requires), and all in
    the folders an administrator, or an intruder, writes to."""
    found: Set[str] = set()
    for folder in dict.fromkeys(os.path.realpath(d) for d in folders):
        try:
            entries = sorted(os.listdir(folder))
        except FileNotFoundError:
            continue
        except OSError as e:
            problem(f"{folder}: {e.strerror or e}")
            continue
        for entry in entries:
            path = os.path.join(folder, entry)
            if entry.endswith((".wants", ".requires")) and os.path.isdir(path):
                found |= {n for n in os.listdir(path) if n.endswith(kind)}
            elif entry.endswith(kind) and folder in own:
                found.add(entry)
            elif entry.endswith(kind + ".d") and folder in own:
                found.add(entry[:-2])
    return {n for n in found if not n.startswith("@")}

def _programs(text: str) -> List[str]:
    """The programs a unit starts."""
    return re.findall(r"(?m)^\s*Exec(?:Start|StartPre|StartPost|Stop|StopPost|Reload|Condition)\s*=\s*[-@+!:|]*\"?([^\s\"]+)", text)

def inspect_unit(name: str, folders) -> Optional[Dict[str, Any]]:
    path = _unit(name, folders)
    if path and os.path.realpath(path) == "/dev/null":
        return None                             # masked: cannot start
    parts = ([path] if path else []) + _dropins(name, folders)
    if not parts:
        return None
    item: Dict[str, Any] = {"path": parts[0], "name": name, "hash": sha256_file(parts[0]), "suspicious": [], "notes": []}
    for part in parts:
        one = inspect(part)
        if one is None:
            continue
        extra = "" if part == path else f" (in {part})"
        item["suspicious"] += [s + extra for s in one["suspicious"]]
        item["notes"] += [n + extra for n in one["notes"]]
        if part != path:
            item.setdefault("drop_ins", {})[part] = one["hash"]
        for program in _programs(read_file(part) or ""):
            if re.match(r"(/tmp|/var/tmp|/dev/shm)/", program):
                item["suspicious"].append(f"starts a program in a temporary folder: {program}")
            elif re.search(r"/\.[^/.]", program):
                item["suspicious"].append(f"starts a hidden program: {program}")
    item["suspicious"] = list(dict.fromkeys(item["suspicious"]))
    return item

def _units(kind: str, folders, own) -> List[Dict[str, Any]]:
    findings = []
    for name in sorted(_names(folders, kind, own)):
        item = inspect_unit(name, folders)
        if item:
            show(item)
            findings.append(item)
    return findings

def audit_systemd() -> Dict[str, List]:
    title("SYSTEMD SERVICES  (started at boot, or added to this system)")
    findings = _units(".service", UNIT_DIRS, UNIT_DIRS[:3])
    if not findings:
        print(color("  [*] No services found.", C.DIM))
    title("SYSTEMD SERVICES OF USERS")
    folders = ["/etc/systemd/user"] + [f"{h}/.config/systemd/user" for _, h in homes()]
    users: List[Dict[str, Any]] = []
    for folder in folders:
        users += _units(".service", (folder, "/usr/lib/systemd/user"), (folder,))
    users = list({i["path"]: i for i in users}.values())
    if not users:
        print(color("  [*] No services of users found.", C.DIM))
    bad = sum(1 for i in findings + users if i["suspicious"])
    print()
    print(color(f"  Total: {len(findings) + len(users)}  |  Suspicious: {bad}", C.RED if bad else C.GREEN))
    _log.info("Systemd: %d services, %d suspicious", len(findings) + len(users), bad)
    return {"Systemd Services": findings, "Systemd User Services": users}

def audit_systemd_timers() -> Dict[str, List]:
    """Timer units, and what the service they start does."""
    title("SYSTEMD TIMERS")
    findings = []
    for name in sorted(_names(UNIT_DIRS, ".timer", UNIT_DIRS[:3])):
        item = inspect_unit(name, UNIT_DIRS)
        if not item:
            continue
        target  = re.search(r"(?m)^\s*Unit\s*=\s*(\S+)", read_file(item["path"]) or "")
        service = target.group(1) if target else re.sub(r"\.timer$", ".service", name)
        started = inspect_unit(service, UNIT_DIRS)
        item["starts"] = service
        if started:
            item["suspicious"] += [f"{service}: {s}" for s in started["suspicious"]]
        show(item, color(f"  → {service}", C.DIM))
        findings.append(item)
    if not findings:
        print(color("  [*] No timers found.", C.DIM))
    _log.info("Timers: %d", len(findings))
    return {"Systemd Timers": findings}
#  3 — SHELL PROFILES & SSH KEYS

_PROFILES = ("/etc/profile", "/etc/bash.bashrc", "/etc/bash.bash_logout", "/etc/environment", "/etc/zsh/zshenv", "/etc/zsh/zprofile",
             "/etc/zsh/zshrc", "/etc/zsh/zlogin", "/etc/fish/config.fish")

_DOT_FILES = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_aliases", ".zshenv", ".zshrc", ".zprofile", ".zlogin", ".bash_logout",
              ".bash_history", ".zsh_history", ".config/fish/config.fish", ".xprofile", ".xinitrc", ".xsession", ".xsessionrc")

_KEY = re.compile(r"(?m)^(?!\s*#).*?\b(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+|sk-(?:ssh|ecdsa)\S+)\s+[A-Za-z0-9+/=]{20,}")

def audit_shell_profiles() -> Dict[str, List]:
    title("SHELL PROFILE FILES")
    paths = [p for p in _PROFILES if os.path.isfile(p)] + files_in("/etc/profile.d")
    paths += [p for _, h in homes() for n in _DOT_FILES if os.path.isfile(p := f"{h}/{n}")]
    profiles = collect(paths, "No shell profiles found.")

    title("SSH AUTHORIZED KEYS & CONFIG")
    ssh: List[Dict[str, Any]] = []
    for folder in dict.fromkeys(["/etc/ssh", "/etc/ssh/ssh_config.d", "/etc/ssh/sshd_config.d", "/root/.ssh"] + [f"{h}/.ssh" for _, h in homes()]):
        for path in files_in(folder):
            item = inspect(path)
            if item is None:
                continue
            text, extra = read_file(path) or "", ""
            if os.path.basename(path).startswith("authorized_keys"):
                item["key_count"] = keys = len(_KEY.findall(text))
                extra = color(f"  ({keys} key(s))", C.YELLOW)
                if keys > 5:
                    item["notes"].append(f"many authorized keys ({keys})")
            elif re.match(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text):
                mode = os.stat(path).st_mode
                group = 0o067 if path.startswith("/etc/ssh/") else 0o077    # some systems use a group for host keys
                if mode & group:
                    item["suspicious"].append(f"private key open to others (mode {mode & 0o777:03o})")
            show(item, extra)
            ssh.append(item)
    if not ssh:
        print(color("  [*] No SSH files found.", C.DIM))
    _log.info("Shell profiles: %d  SSH files: %d", len(profiles), len(ssh))
    return {"Shell Profiles": profiles, "SSH Keys": ssh}
#  4 — INIT.D AUDIT

def audit_initd() -> Dict[str, List]:
    title("LEGACY INIT SCRIPTS  (/etc/init.d)")
    findings = collect(files_in("/etc/init.d"), "No scripts found.")
    for item in findings:
        item["executable"] = os.access(item["path"], os.X_OK)
    _log.info("Init.d: %d scripts", len(findings))
    return {"Legacy Init.d": findings}
#  5 — RC.LOCAL AUDIT

def audit_rc_local() -> Dict[str, List]:
    title("RC.LOCAL")
    paths = [p for p in ("/etc/rc.local", "/etc/rc.d/rc.local") if os.path.isfile(p)]
    findings = collect(paths, "No rc.local on this system.")
    for item in findings:
        item["executable"] = os.access(item["path"], os.X_OK)
        if not item["executable"]:
            print(color("    ↳ not executable: it does not run at boot", C.DIM))
        if item["suspicious"]:
            text = read_file(item["path"]) or ""
            item["preview"] = text
            print(color("  ┌─ CONTENT (first 12 lines):", C.DIM))
            for ln in text.splitlines()[:12]:
                print(color("    " + "".join(c if c.isprintable() else " " for c in ln), C.DIM))
    _log.info("rc.local: %d", len(findings))
    return {"rc.local": findings}
#  6 — KERNEL MODULES

def audit_kernel_modules() -> Dict[str, List]:
    title("LOADED KERNEL MODULES")
    findings: List[Dict[str, Any]] = []
    text = read_file("/proc/modules")
    if text is None:
        problem("/proc/modules: not readable")
    else:
        loaded = [ln.split()[0] for ln in text.splitlines() if ln.strip()]
        item: Dict[str, Any] = {"name": "loaded modules", "suspicious": [f"module named like a rootkit: {m}" for m in check_modules(loaded)], "notes": [], "modules": loaded}
        # a module that hides from the list often still has its folder in /sys
        try:
            shown  = {m.replace("-", "_") for m in loaded}
            in_sys = {d.name for d in Path("/sys/module").iterdir() if (d / "initstate").is_file()}
            again  = {ln.split()[0] for ln in (read_file("/proc/modules") or "").splitlines() if ln.strip()}
            item["suspicious"] += [f"module in /sys/module but not in /proc/modules: {m}" for m in sorted(in_sys - shown - again)]
        except OSError as e:
            problem(f"/sys/module: {e.strerror or e}")
        show(item, color(f"  ({len(loaded)})", C.DIM))
        findings.append(item)

    title("AUTO-LOAD CONFIGS")
    paths = [p for p in ["/etc/modules"] + files_in("/etc/modules-load.d", "/usr/lib/modules-load.d", "/run/modules-load.d") if os.path.isfile(p)]
    for path in paths:
        item = inspect(path)
        if item:
            mods = [ln.strip() for ln in (read_file(path) or "").splitlines() if ln.strip() and ln.strip()[0] not in "#;"]
            item["modules"] = mods
            item["suspicious"] += [f"module named like a rootkit: {m}" for m in check_modules(mods)]
            show(item, color(f"  ({len(mods)} entries)", C.DIM))
            findings.append(item)

    title("MODPROBE.D")
    findings += collect(files_in("/etc/modprobe.d", "/usr/lib/modprobe.d"), "No modprobe configuration found.")
    _log.info("Kernel modules: %d findings", len(findings))
    return {"Kernel Modules": findings}
