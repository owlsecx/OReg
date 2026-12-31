from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import os
import re
import shutil
import stat

from .audits_scheduling_startup import collect, title
from .colours import C, color
from .indicators import KNOWN_SUID, is_escape
from .logging_setup import _log
from .packages import have_packages, package_state
from .utility import files_in, homes, inspect, problem, read_file, run_cmd, sha256_file, show
# Audits — suid / at / xdg / ld_preload / passwd / sudoers / caps / path

# file systems without files of their own, or on another machine
_SKIP_FS = {"proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "pstore", "bpf", "tracefs", "debugfs", "securityfs", "configfs", "fusectl",
            "mqueue", "hugetlbfs", "autofs", "binfmt_misc", "efivarfs", "rpc_pipefs", "nsfs", "nfs", "nfs4", "cifs", "smb3", "sshfs", "9p", "ramfs"}

def local_mounts() -> List[str]:
    """Mount points of this machine's own disks, /tmp and /home included."""
    found: Dict[int, str] = {}
    for line in (read_file("/proc/self/mounts") or "").splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] in _SKIP_FS or parts[2].startswith("fuse"):
            continue
        point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[1])
        try:
            found.setdefault(os.stat(point).st_dev, point)
        except OSError:
            continue
    return sorted(set(found.values()) | {"/"})

def _judge_program(item: Dict[str, Any], path: str, what: str, known: bool) -> None:
    """A program with special rights: is it one that should have them?"""
    name, state = os.path.basename(path), package_state(path)
    if state is False:
        item["suspicious"].append(f"{what}: content differs from what its package delivered")
    if is_escape(name):
        item["suspicious"].append(f"{what}: {name} gives everybody a way to become root")
    elif re.match(r"/(tmp|var/tmp|dev/shm|home)/", path) or re.search(r"/\.[^/.]", path):
        item["suspicious"].append(f"{what}: in a place where users can put files")
    elif state is None and (have_packages() or not known) and not path.startswith("/snap/"):
        item["suspicious"].append(f"{what}: belongs to no installed package")
    elif not known and not path.startswith("/snap/") and not item["suspicious"]:
        item["notes"].append(f"{what}: from an installed package, not on the list of usual ones")

def audit_suid() -> Dict[str, List]:
    title("SUID / SGID BINARIES")
    mounts = local_mounts()
    print(color(f"  [*] Scanning {', '.join(mounts)} … (may take a moment)", C.DIM))
    out = run_cmd(["find", *mounts, "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-print0"], timeout=600)
    findings: List[Dict[str, Any]] = []
    for path in sorted(set(filter(None, out.split("\0")))):
        try:
            st = os.stat(path)
        except OSError:
            continue
        item: Dict[str, Any] = {"path": path, "hash": sha256_file(path), "suspicious": [], "notes": [], "uid": st.st_uid, "mode": f"{st.st_mode & 0o7777:04o}"}
        what = "SUID" if st.st_mode & stat.S_ISUID else "SGID"
        _judge_program(item, path, what, os.path.basename(path) in KNOWN_SUID)
        show(item, color(f"  uid={st.st_uid} {item['mode']}", C.DIM))
        findings.append(item)
    _log.info("SUID: %d total", len(findings))
    return {"SUID/SGID Binaries": findings}
#  8 — AT JOBS

def audit_at_jobs() -> Dict[str, List]:
    title("AT JOBS")
    paths = [p for p in files_in("/var/spool/at", "/var/spool/cron/atjobs") if not os.path.basename(p).startswith(".")]
    findings = collect(paths, "No at jobs found.")
    _log.info("At jobs: %d found", len(findings))
    return {"At Jobs": findings}
#  9 — XDG AUTOSTART

def audit_xdg_autostart() -> Dict[str, List]:
    title("XDG AUTOSTART ENTRIES")
    findings: List[Dict[str, Any]] = []
    for path in files_in("/etc/xdg/autostart", *(f"{h}/.config/autostart" for _, h in homes())):
        item = inspect(path) if path.endswith(".desktop") else None
        if item is None:
            continue
        line = re.search(r"(?m)^Exec\s*=\s*(.*)$", read_file(path) or "")
        item["exec"] = line.group(1) if line else ""
        program = item["exec"].strip().strip("\"").split(" ")[0]
        if re.search(r"/\.(?!local/|config/)[^/.]", program):
            item["suspicious"].append(f"starts a hidden program: {program}")
        show(item, color(f"  Exec: {''.join(c for c in item['exec'] if c.isprintable())}", C.DIM))
        findings.append(item)
    if not findings:
        print(color("  [*] No XDG autostart entries found.", C.DIM))
    _log.info("XDG autostart: %d entries", len(findings))
    return {"XDG Autostart": findings}
#  10 — LD_PRELOAD / LD_LIBRARY_PATH

def audit_ld_preload() -> Dict[str, List]:
    title("LIBRARY SEARCH PATHS AND PRELOADED LIBRARIES")
    findings: List[Dict[str, Any]] = []
    for path in files_in("/etc/ld.so.conf.d") + [p for p in ("/etc/ld.so.conf", "/etc/ld.so.preload") if os.path.isfile(p)]:
        item = inspect(path)
        if item is None:
            continue
        lines = [ln.split("#")[0].strip() for ln in (read_file(path) or "").splitlines()]
        lines = [ln for ln in lines if ln]
        if path == "/etc/ld.so.preload":
            item["suspicious"] += [f"library loaded into every program: {ln}" for ln in lines]
        else:
            for ln in lines:
                if re.match(r"/(tmp|var/tmp|dev/shm|home)(/|$)", ln):
                    item["suspicious"].append(f"libraries from a place where users can write: {ln}")
                elif not re.match(r"(include\s|/lib|/usr/|/opt/)", ln):
                    item["notes"].append(f"unusual library folder: {ln}")
        show(item)
        findings.append(item)

    # programs that run with LD_PRELOAD at this moment
    libs: Dict[str, List[str]] = {}
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            env  = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
            comm = Path(f"/proc/{pid}/comm").read_text(errors="replace").strip()
        except OSError:
            continue
        for entry in env:
            if entry.startswith(b"LD_PRELOAD=") and len(entry) > 11:
                libs.setdefault(entry[11:].decode("utf-8", "replace"), []).append(f"{comm} ({pid})")
    for lib, programs in sorted(libs.items()):
        item = {"name": f"LD_PRELOAD={lib}", "suspicious": [], "notes": [f"in {len(programs)} running program(s): {', '.join(sorted(programs))}"]}
        for part in re.split(r"[:\s]+", lib):
            # a name without a folder is looked up in the system's own ones
            if "/" in part and "$" not in part and package_state(part) is not True:
                item["suspicious"].append(f"preloaded library that no package delivered: {part}")
        show(item)
        findings.append(item)
    if not findings:
        print(color("  [*] Nothing found.", C.DIM))
    _log.info("LD_PRELOAD: %d entries, %d live", len(findings), len(libs))
    return {"LD_PRELOAD": findings}
#  11 — /etc/passwd & /etc/shadow ANOMALIES

_NO_LOGIN = {"nologin", "false", "sync", "halt", "shutdown", ""}

def audit_passwd() -> Dict[str, List]:
    title("/etc/passwd AND /etc/shadow")
    findings: List[Dict[str, Any]] = []
    text = read_file("/etc/passwd")
    if text is None:
        problem("/etc/passwd: not readable")
        return {"Passwd Anomalies": []}
    shells = {ln.strip() for ln in (read_file("/etc/shells") or "").splitlines() if ln.startswith("/")}
    accounts = 0
    for ln in text.splitlines():
        parts = ln.split(":")
        if len(parts) < 7:
            if ln.strip():
                findings.append({"name": "/etc/passwd", "suspicious": [], "notes": [f"line that is no account: {ln[:80]}"]})
            continue
        accounts += 1
        user, uid, shell = parts[0], parts[2], parts[6].strip()
        item: Dict[str, Any] = {"name": f"account {user}", "user": user, "uid": uid, "shell": shell, "suspicious": [], "notes": []}
        if uid.isdigit() and int(uid) == 0 and user != "root":
            item["suspicious"].append("has uid 0: a second root")
        if re.match(r"/(tmp|var/tmp|dev/shm)/", shell):
            item["suspicious"].append(f"login shell in a temporary folder: {shell}")
        elif os.path.basename(shell) not in _NO_LOGIN and shell not in shells:
            item["notes"].append(f"login shell not in /etc/shells: {shell}")
        if item["suspicious"] or item["notes"]:
            findings.append(item)
    if os.path.exists("/etc/shadow"):
        mode = os.stat("/etc/shadow").st_mode
        if mode & 0o007 or mode & 0o020:
            findings.append({"path": "/etc/shadow", "suspicious": [f"password hashes open to others (mode {mode & 0o777:03o})"], "notes": []})
    for item in findings:
        show(item)
    if not findings:
        print(color(f"  [OK] {accounts} accounts, nothing unusual; permissions of /etc/shadow are correct.", C.GREEN))
    _log.info("Passwd: %d accounts, %d findings", accounts, len(findings))
    return {"Passwd Anomalies": findings}
#  12 — SUDOERS

def _sudo_rules(path: str) -> List[str]:
    text = re.sub(r"\\\r?\n\s*", " ", read_file(path) or "")
    # "#1000 ALL=…" is a rule for a user number, "#include" is a command
    return [ln for ln in map(str.strip, text.splitlines()) if ln and not re.match(r"#(?!\d+\s|include)", ln)]

def audit_sudoers() -> Dict[str, List]:
    title("SUDOERS & NOPASSWD RULES")
    findings: List[Dict[str, Any]] = []
    waiting, seen = ["/etc/sudoers"], set()
    while waiting:
        path = waiting.pop(0)
        if path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        item = inspect(path)
        if item is None:
            continue
        for rule in _sudo_rules(path):
            inc = re.match(r"[@#]include(dir)?\s+\"?([^\"]+)", rule)
            if inc:
                target = os.path.join(os.path.dirname(path), inc.group(2).strip())
                # sudo itself skips names with a dot or a ~ at the end
                waiting += [p for p in files_in(target) if "." not in os.path.basename(p) and not p.endswith("~")] if inc.group(1) else [target]
                continue
            low = rule.lower()
            who = rule.split()[0]
            if re.match(r"defaults\b", low):
                if re.search(r"!\s*authenticate\b", low):
                    item["suspicious"].append(f"no password asked: {rule}")
            elif re.search(r"\bnopasswd\s*:", low):
                item["suspicious"].append(f"no password asked: {rule}")
            elif re.search(r"=\s*(\([^)]*\)\s*)?(\w+:\s*)*all\s*$", low) and who not in ("root", "%sudo", "%wheel", "%admin") and not re.match(r"\w+_alias\b", low):
                item["notes"].append(f"all commands, with password: {rule}")
        show(item)
        findings.append(item)
    if not findings:
        print(color("  [*] No sudoers files found.", C.DIM))
    _log.info("Sudoers: %d files scanned", len(findings))
    return {"Sudoers": findings}
#  13 — FILE CAPABILITIES

_HIGH_CAPS = {"cap_setuid", "cap_setgid", "cap_sys_admin", "cap_sys_ptrace", "cap_dac_read_search", "cap_net_raw", "cap_sys_rawio",
              "cap_dac_override", "cap_chown", "cap_fowner", "cap_setfcap", "cap_sys_module"}

# capability → programs that usually have it
_USUAL_CAPS = {"cap_net_raw": {"ping", "fping", "arping", "mtr-packet", "dumpcap", "traceroute6.iputils", "clockdiff"},
               "cap_setuid": {"newuidmap"}, "cap_setgid": {"newgidmap"}}

def audit_capabilities() -> Dict[str, List]:
    title("FILE CAPABILITIES")
    tool = shutil.which("getcap") or shutil.which("getcap", path="/sbin:/usr/sbin")
    if not tool:
        problem("file capabilities: the program getcap is not installed (package libcap2-bin)")
        return {"File Capabilities": []}
    print(color("  [*] Scanning … (may take a moment)", C.DIM))
    tops = [f"/{d}" for d in sorted(os.listdir("/")) if d not in ("proc", "sys", "dev") and os.path.isdir(f"/{d}") and not os.path.islink(f"/{d}")]
    findings: List[Dict[str, Any]] = []
    for ln in run_cmd([tool, "-r", *tops], timeout=600).splitlines():
        # "/usr/bin/ping cap_net_raw=ep", older versions "/usr/bin/ping = cap_net_raw+ep"
        m = re.match(r"(/.*?) (?:= )?((?:cap_\w+|all|=)\S*(?: \S+)*)$", ln.strip(), re.I)
        if not m:
            continue
        path, caps = m.group(1), m.group(2).lower()
        high = sorted(c for c in _HIGH_CAPS if re.search(rf"\b{c}\b", caps)) or (["all"] if re.match(r"(all)?=", caps) else [])
        item: Dict[str, Any] = {"path": path, "hash": sha256_file(path), "caps": caps, "high_caps": high, "suspicious": [], "notes": []}
        if high:
            usual = all(os.path.basename(path) in _USUAL_CAPS.get(c, ()) for c in high)
            _judge_program(item, path, caps, usual)
        show(item, color(f"  {caps}", C.DIM))
        findings.append(item)
    if not findings:
        print(color("  [OK] No file capabilities set.", C.GREEN))
    _log.info("Capabilities: %d found", len(findings))
    return {"File Capabilities": findings}
#  14 — WRITABLE PATH ENTRIES

def audit_writable_path() -> Dict[str, List]:
    title("WRITABLE SYSTEM PATH ENTRIES")
    findings: List[Dict[str, Any]] = []
    for d in dict.fromkeys(os.getenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(":")):
        item: Dict[str, Any] = {"path": d or "(empty entry)", "suspicious": [], "notes": []}
        if not d.startswith("/"):
            item["suspicious"].append("not a full path: programs of the current folder are run")
        else:
            try:
                st = os.stat(d)
            except FileNotFoundError:
                continue
            except OSError as e:
                problem(f"{d}: {e.strerror or e}")
                continue
            if st.st_mode & stat.S_IWOTH:
                item["suspicious"].append("everybody can write here")
            elif st.st_uid != 0:
                item["suspicious"].append(f"belongs to an ordinary user (uid {st.st_uid})")
            elif st.st_mode & stat.S_IWGRP and st.st_gid != 0:
                item["notes"].append(f"a group can write here (gid {st.st_gid})")
        show(item)
        findings.append(item)
    _log.info("PATH: %d folders", len(findings))
    return {"Writable PATH": findings}
