from __future__ import annotations

from pathlib import Path
from typing import Dict, List
import os
import shutil
import stat

from .colours import C, color
from .logging_setup import _log
from .utility import _is_known_suid, _print_finding, check_content, read_file, run_cmd, sha256_file

# ═══════════════════════════════════════════════════════════════
# Audits — suid / at / xdg / ld_preload / passwd / sudoers / caps / path
# ═══════════════════════════════════════════════════════════════


def audit_suid() -> Dict[str, List]:
    print()
    print(color("  ┌─ SUID / SGID BINARIES", C.YELLOW + C.BOLD))
    print(color("  [*] Scanning filesystem … (may take a moment)", C.DIM))
    findings: List[Dict] = []

    out = run_cmd(
        ["find", "/", "-xdev",
         "(", "-perm", "-4000", "-o", "-perm", "-2000", ")",
         "-type", "f", "-print"],
        timeout=120,
    )

    lines = [l.strip() for l in out.splitlines() if l.strip()]
    unknown = [p for p in lines if not _is_known_suid(p)]
    known   = [p for p in lines if _is_known_suid(p)]

    print(color(
        f"  Total SUID/SGID: {len(lines)}  |  "
        f"Known: {len(known)}  |  Unknown: {len(unknown)}",
        C.CYAN,
    ))
    print()

    if unknown:
        print(color("  ┌─ UNKNOWN / SUSPICIOUS SUID BINARIES", C.RED + C.BOLD))
        for p in unknown:
            h = sha256_file(p)
            # Check owner
            try:
                st    = Path(p).stat()
                owner = st.st_uid
            except OSError:
                owner = -1
            owner_s = color(f"  uid={owner}", C.DIM)
            print(f"  {color('[ALERT]', C.RED)} "
                  f"{color(p, C.WHITE)}{owner_s}")
            print(color(f"    SHA256: {h}", C.DIM))
            findings.append({"path": p, "hash": h, "known": False, "uid": owner})
    else:
        print(color("  [OK] All SUID/SGID binaries are on the known-good list.", C.GREEN))

    for p in known:
        findings.append({"path": p, "hash": sha256_file(p), "known": True})

    _log.info("SUID: %d total, %d unknown", len(lines), len(unknown))
    return {"SUID/SGID Binaries": findings}

# ═══════════════════════════════════════════════════════════════
#  8 — AT JOBS
# ═══════════════════════════════════════════════════════════════

def audit_at_jobs() -> Dict[str, List]:
    print()
    print(color("  ┌─ AT JOBS  (/var/spool/at)", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    at_dirs = ["/var/spool/at", "/var/spool/cron/atjobs"]
    for at_dir in at_dirs:
        d = Path(at_dir)
        if not d.is_dir():
            continue
        for fp in d.iterdir():
            if not fp.is_file():
                continue
            content = read_file(str(fp))
            if content is None:
                continue
            susp = check_content(content)
            h    = sha256_file(str(fp))
            _print_finding(str(fp), susp)
            findings.append({"path": str(fp), "hash": h, "suspicious": susp})

    # Also query `atq`
    atq = run_cmd(["atq"])
    if atq.strip():
        print(color("  ┌─ Pending at queue entries:", C.DIM))
        for ln in atq.splitlines()[:20]:
            print(color(f"    {ln}", C.DIM))

    if not findings and not atq.strip():
        print(color("  [*] No at jobs found.", C.DIM))

    _log.info("At jobs: %d found", len(findings))
    return {"At Jobs": findings}

# ═══════════════════════════════════════════════════════════════
#  9 — XDG AUTOSTART
# ═══════════════════════════════════════════════════════════════

def audit_xdg_autostart() -> Dict[str, List]:
    print()
    print(color("  ┌─ XDG AUTOSTART ENTRIES", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    xdg_dirs = ["/etc/xdg/autostart"]
    try:
        for line in Path("/etc/passwd").read_text(errors="ignore").splitlines():
            parts = line.split(":")
            if len(parts) >= 6:
                d = Path(parts[5]) / ".config" / "autostart"
                if d.is_dir():
                    xdg_dirs.append(str(d))
    except OSError:
        pass

    for xdg_dir in xdg_dirs:
        d = Path(xdg_dir)
        if not d.is_dir():
            continue
        for fp in d.glob("*.desktop"):
            content = read_file(str(fp))
            if content is None:
                continue
            susp = check_content(content)
            h    = sha256_file(str(fp))
            # Exec= line
            exec_line = next(
                (l for l in content.splitlines() if l.startswith("Exec=")), ""
            )
            extra = color(f"  Exec: {exec_line[5:60]}", C.DIM) if exec_line else ""
            _print_finding(str(fp), susp, extra)
            findings.append({
                "path":      str(fp),
                "hash":      h,
                "exec":      exec_line,
                "suspicious": susp,
            })

    if not findings:
        print(color("  [*] No XDG autostart entries found.", C.DIM))

    _log.info("XDG autostart: %d entries", len(findings))
    return {"XDG Autostart": findings}

# ═══════════════════════════════════════════════════════════════
#  10 — LD_PRELOAD / LD_LIBRARY_PATH
# ═══════════════════════════════════════════════════════════════

def audit_ld_preload() -> Dict[str, List]:
    print()
    print(color("  ┌─ LD_PRELOAD / LD_LIBRARY_PATH OVERRIDES", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    ld_files = (
        list(Path("/etc/ld.so.conf.d").glob("*.conf"))
        if Path("/etc/ld.so.conf.d").is_dir() else []
    ) + [Path("/etc/ld.so.conf"), Path("/etc/ld.so.preload")]

    for fp in ld_files:
        if not fp.is_file():
            continue
        content = read_file(str(fp))
        if content is None:
            continue
        susp = check_content(content)
        h    = sha256_file(str(fp))
        # Flag non-standard .so paths
        extra_libs = [l.strip() for l in content.splitlines()
                      if l.strip() and not l.startswith("#")
                      and not l.startswith("/lib")
                      and not l.startswith("/usr")]
        if extra_libs:
            susp = list(susp) + [f"non-standard lib path: {extra_libs[0]}"]

        _print_finding(str(fp), susp)
        if content.strip():
            for ln in content.splitlines()[:5]:
                if ln.strip() and not ln.startswith("#"):
                    print(color(f"    ↳ {ln.strip()[:80]}", C.DIM))
        findings.append({"path": str(fp), "hash": h, "suspicious": susp})

    # Check running process environment for LD_PRELOAD
    proc_preload: List[str] = []
    try:
        for pid_dir in Path("/proc").iterdir():
            if not pid_dir.name.isdigit():
                continue
            env_file = pid_dir / "environ"
            if not env_file.exists():
                continue
            try:
                env = env_file.read_bytes().decode(errors="ignore")
                if "LD_PRELOAD" in env:
                    comm = (pid_dir / "comm").read_text().strip()
                    proc_preload.append(f"pid={pid_dir.name} ({comm})")
            except OSError:
                pass
    except OSError:
        pass

    if proc_preload:
        print(color(f"  [!] LD_PRELOAD active in running processes:", C.ORANGE + C.BOLD))
        for p in proc_preload[:10]:
            print(color(f"    ↳ {p}", C.ORANGE))
        findings.append({"type": "live_ld_preload", "processes": proc_preload})

    if not findings:
        print(color("  [*] No LD_PRELOAD anomalies found.", C.DIM))

    _log.info("LD_PRELOAD: %d entries, %d live procs", len(findings), len(proc_preload))
    return {"LD_PRELOAD": findings}

# ═══════════════════════════════════════════════════════════════
#  11 — /etc/passwd & /etc/shadow ANOMALIES
# ═══════════════════════════════════════════════════════════════

def audit_passwd() -> Dict[str, List]:
    print()
    print(color("  ┌─ /etc/passwd ANOMALIES", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    try:
        lines = Path("/etc/passwd").read_text(errors="ignore").splitlines()
    except OSError:
        print(color("  [!] Cannot read /etc/passwd.", C.ORANGE))
        return {"Passwd Anomalies": []}

    for ln in lines:
        parts = ln.split(":")
        if len(parts) < 7:
            continue
        username, _, uid, gid, _, home, shell = parts[:7]
        anomalies: List[str] = []

        # UID 0 for non-root account
        if uid == "0" and username != "root":
            anomalies.append(f"uid=0 on non-root account ({username})")

        # Suspicious shell
        if shell.strip() and shell not in (
            "/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh",
            "/bin/zsh", "/usr/bin/zsh", "/usr/bin/fish",
            "/usr/sbin/nologin", "/sbin/nologin",
            "/bin/false", "/usr/bin/false",
            "/bin/sync", "/bin/dash", "/usr/bin/dash", "",
        ):
            anomalies.append(f"unusual shell: {shell}")

        if anomalies:
            print(f"  {color('[ALERT]', C.RED + C.BOLD)} "
                  f"{color(username, C.WHITE)}")
            for a in anomalies:
                print(color(f"    ↳ {a}", C.ORANGE))
            findings.append({"user": username, "uid": uid,
                              "shell": shell, "suspicious": anomalies})

    if not findings:
        print(color("  [OK] No passwd anomalies found.", C.GREEN))

    # /etc/shadow world-readable check
    print()
    print(color("  ┌─ /etc/shadow PERMISSIONS", C.YELLOW + C.BOLD))
    shadow = Path("/etc/shadow")
    if shadow.exists():
        try:
            mode = shadow.stat().st_mode
            if mode & 0o004:
                print(color("  [ALERT] /etc/shadow is world-readable!", C.RED + C.BOLD))
                findings.append({"path": "/etc/shadow", "suspicious": ["world-readable"]})
            else:
                print(color("  [OK] /etc/shadow permissions look correct.", C.GREEN))
        except OSError:
            pass
    else:
        print(color("  [*] /etc/shadow not found.", C.DIM))

    _log.info("Passwd anomalies: %d", len(findings))
    return {"Passwd Anomalies": findings}

# ═══════════════════════════════════════════════════════════════
#  12 — SUDOERS
# ═══════════════════════════════════════════════════════════════

def audit_sudoers() -> Dict[str, List]:
    print()
    print(color("  ┌─ SUDOERS & NOPASSWD RULES", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    sudoers_files: List[str] = ["/etc/sudoers"]
    sd = Path("/etc/sudoers.d")
    if sd.is_dir():
        sudoers_files += [str(f) for f in sd.iterdir() if f.is_file()]

    for path in sudoers_files:
        content = read_file(path)
        if content is None:
            continue
        susp: List[str] = []
        nopasswd_lines: List[str] = []

        for ln in content.splitlines():
            stripped = ln.strip()
            if stripped.startswith("#") or not stripped:
                continue
            low = stripped.lower()
            if "nopasswd" in low:
                nopasswd_lines.append(stripped)
                susp.append("NOPASSWD rule")
            if "all=(all" in low and "all" in low:
                susp.append("ALL=(ALL) ALL rule")
            if "!authenticate" in low:
                susp.append("!authenticate")

        susp = list(dict.fromkeys(susp))  # deduplicate preserving order
        h    = sha256_file(path)
        _print_finding(path, susp)
        if nopasswd_lines:
            for ln in nopasswd_lines[:5]:
                print(color(f"    ↳ {ln[:80]}", C.ORANGE))
        findings.append({"path": path, "hash": h, "suspicious": susp})

    if not findings:
        print(color("  [*] No sudoers files found.", C.DIM))

    _log.info("Sudoers: %d files scanned", len(findings))
    return {"Sudoers": findings}

# ═══════════════════════════════════════════════════════════════
#  13 — FILE CAPABILITIES
# ═══════════════════════════════════════════════════════════════

def audit_capabilities() -> Dict[str, List]:
    print()
    print(color("  ┌─ FILE CAPABILITIES  (getcap -r /)", C.YELLOW + C.BOLD))
    print(color("  [*] Scanning … (may take a moment)", C.DIM))
    findings: List[Dict] = []

    if not shutil.which("getcap"):
        print(color("  [*] 'getcap' not found — skipping.", C.DIM))
        return {"File Capabilities": []}

    out = run_cmd(["getcap", "-r", "/"], timeout=120)
    HIGH_CAPS = {
        "cap_setuid", "cap_setgid", "cap_sys_admin",
        "cap_sys_ptrace", "cap_dac_read_search",
        "cap_net_raw", "cap_sys_rawio",
        "cap_dac_override", "cap_chown",
    }

    for ln in out.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        parts = ln.split(" = ", 1) if " = " in ln else ln.split(None, 1)
        path  = parts[0] if parts else ln
        caps  = parts[1].lower() if len(parts) > 1 else ""
        high  = [c for c in HIGH_CAPS if c in caps]
        h     = sha256_file(path)
        if high:
            print(f"  {color('[ALERT]', C.RED + C.BOLD)} "
                  f"{color(path, C.WHITE)}")
            print(color(f"    ↳ Caps: {caps}  High: {', '.join(high)}", C.ORANGE))
        else:
            print(f"  {color('[OK]   ', C.GREEN)} "
                  f"{color(path, C.DIM)}  {color(caps, C.DIM)}")
        findings.append({"path": path, "hash": h, "caps": caps,
                         "high_caps": high, "suspicious": high})

    if not findings:
        print(color("  [OK] No file capabilities set.", C.GREEN))

    _log.info("Capabilities: %d found", len(findings))
    return {"File Capabilities": findings}

# ═══════════════════════════════════════════════════════════════
#  14 — WRITABLE PATH ENTRIES
# ═══════════════════════════════════════════════════════════════

def audit_writable_path() -> Dict[str, List]:
    print()
    print(color("  ┌─ WRITABLE SYSTEM PATH ENTRIES", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    system_path = os.getenv("PATH", "/usr/local/sbin:/usr/local/bin:"
                                     "/usr/sbin:/usr/bin:/sbin:/bin")
    dirs = system_path.split(":")

    for d in dirs:
        p = Path(d)
        if not p.is_dir():
            continue
        try:
            mode  = p.stat().st_mode
            world_write = bool(mode & stat.S_IWOTH)
            group_write = bool(mode & stat.S_IWGRP)
            if world_write:
                print(f"  {color('[ALERT]', C.RED + C.BOLD)} "
                      f"{color(d, C.WHITE)}"
                      f"{color('  (world-writable!)', C.RED)}")
                findings.append({"path": d, "suspicious": ["world-writable PATH dir"]})
            elif group_write:
                print(f"  {color('[WARN] ', C.ORANGE)} "
                      f"{color(d, C.WHITE)}"
                      f"{color('  (group-writable)', C.YELLOW)}")
                findings.append({"path": d, "suspicious": ["group-writable PATH dir"]})
            else:
                print(f"  {color('[OK]   ', C.GREEN)} {color(d, C.DIM)}")
        except OSError:
            pass

    if not findings:
        print(color("  [OK] All PATH directories have safe permissions.", C.GREEN))

    _log.info("Writable PATH: %d issues", len(findings))
    return {"Writable PATH": findings}
