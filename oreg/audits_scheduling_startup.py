from __future__ import annotations

from pathlib import Path
from typing import Dict, List
import os

from .colours import C, color
from .logging_setup import _log
from .utility import _print_finding, _status_tag, check_content, check_modules, read_file, run_cmd, sha256_file

# ═══════════════════════════════════════════════════════════════
# Audits — cron / systemd / shell+ssh / init.d / rc.local / kmod
# ═══════════════════════════════════════════════════════════════


def audit_cron() -> Dict[str, List]:
    print()
    print(color("  ┌─ SYSTEM CRON JOBS", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    cron_paths = [
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/cron.hourly",
        "/etc/cron.monthly",
        "/etc/cron.weekly",
        "/var/spool/cron/crontabs",
    ]

    for path in cron_paths:
        p = Path(path)
        if not p.exists():
            continue
        files = list(p.iterdir()) if p.is_dir() else [p]
        for fp in files:
            if not fp.is_file():
                continue
            content = read_file(str(fp))
            if content is None:
                continue
            susp = check_content(content)
            h    = sha256_file(str(fp))
            _print_finding(str(fp), susp)
            findings.append({"path": str(fp), "hash": h, "suspicious": susp})
            _log.info("Cron: %s  susp=%s", fp, bool(susp))

    if not findings:
        print(color("  [*] No system cron files found.", C.DIM))

    # User crontabs
    print()
    print(color("  ┌─ USER CRONTABS", C.YELLOW + C.BOLD))
    user_findings: List[Dict] = []
    try:
        users_out = run_cmd(["cut", "-d:", "-f1", "/etc/passwd"])
        for user in users_out.splitlines()[:50]:
            user = user.strip()
            if not user:
                continue
            cr = run_cmd(["crontab", "-u", user, "-l"])
            if cr.strip() and "no crontab for" not in cr.lower():
                susp = check_content(cr)
                print(f"  {_status_tag(susp)} user: {color(user, C.CYAN)}")
                if susp:
                    print(color(f"    ↳ Keywords: {', '.join(susp)}", C.ORANGE))
                user_findings.append({"user": user, "suspicious": susp})
    except Exception as e:
        print(color(f"  [!] {e}", C.RED))

    if not user_findings:
        print(color("  [*] No user crontabs found.", C.DIM))

    susp_total = sum(1 for f in findings if f["suspicious"]) + \
                 sum(1 for u in user_findings if u["suspicious"])
    _log.info("Cron audit: %d system, %d user, %d suspicious",
              len(findings), len(user_findings), susp_total)
    return {"System Cron": findings, "User Crontabs": user_findings}

# ═══════════════════════════════════════════════════════════════
#  2 — SYSTEMD AUDIT
# ═══════════════════════════════════════════════════════════════

def audit_systemd() -> Dict[str, List]:
    print()
    print(color("  ┌─ ENABLED SYSTEMD SERVICES", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    out   = run_cmd(["systemctl", "list-unit-files",
                     "--type=service", "--state=enabled", "--no-legend"])
    lines = [l.strip() for l in out.splitlines()
             if l.strip() and ".service" in l]

    if not lines:
        print(color("  [*] No enabled services found or systemctl unavailable.", C.DIM))
        return {"Systemd Services": []}

    unit_dirs = [
        "/etc/systemd/system",
        "/lib/systemd/system",
        "/usr/lib/systemd/system",
        "/run/systemd/system",
    ]

    for line in lines:
        svc      = line.split()[0]
        svc_name = svc.replace(".service", "")
        unit_path = ""
        susp: List[str] = []

        for d in unit_dirs:
            candidate = Path(d) / svc
            if candidate.exists():
                unit_path = str(candidate)
                content   = read_file(unit_path)
                if content:
                    susp = check_content(content)
                break

        if susp:
            print(f"  {_status_tag(susp)} {color(svc_name, C.WHITE)}")
            if unit_path:
                print(color(f"    ↳ Unit: {unit_path}", C.DIM))
            print(color(f"    ↳ Keywords: {', '.join(susp)}", C.ORANGE))
        else:
            print(f"  {color('[OK]   ', C.GREEN)} {color(svc_name, C.DIM)}")

        h = sha256_file(unit_path) if unit_path else "N/A"
        findings.append({
            "service":   svc_name,
            "unit_file": unit_path,
            "hash":      h,
            "suspicious": susp,
        })

    susp_count = sum(1 for f in findings if f["suspicious"])
    print()
    print(color(
        f"  Total: {len(findings)}  |  Suspicious: {susp_count}",
        C.GREEN if susp_count == 0 else C.RED,
    ))
    _log.info("Systemd: %d services, %d suspicious", len(findings), susp_count)
    return {"Systemd Services": findings}

# ═══════════════════════════════════════════════════════════════
#  3 — SHELL PROFILES & SSH KEYS
# ═══════════════════════════════════════════════════════════════

def audit_shell_profiles() -> Dict[str, List]:
    print()
    print(color("  ┌─ SHELL PROFILE FILES", C.YELLOW + C.BOLD))
    profile_findings: List[Dict] = []

    global_profiles = [
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/environment",
        "/etc/zsh/zshenv", "/etc/zsh/zprofile", "/etc/zsh/zshrc",
        "/etc/fish/config.fish",
    ]

    for p in global_profiles:
        if not Path(p).is_file():
            continue
        content = read_file(p)
        if content is None:
            continue
        susp = check_content(content)
        h    = sha256_file(p)
        _print_finding(p, susp)
        profile_findings.append({"path": p, "hash": h, "suspicious": susp})

    # Per-user dot files
    user_dot_files = (
        ".bashrc", ".bash_profile", ".profile",
        ".zshrc", ".zprofile", ".bash_logout",
        ".bash_history", ".config/fish/config.fish",
        ".xprofile", ".xinitrc",
    )
    try:
        passwd_lines = Path("/etc/passwd").read_text(encoding="utf-8",
                                                     errors="ignore").splitlines()
        for line in passwd_lines:
            parts = line.split(":")
            if len(parts) < 6:
                continue
            home = parts[5]
            if not home or not Path(home).is_dir():
                continue
            for pf in user_dot_files:
                fp = Path(home) / pf
                if not fp.is_file():
                    continue
                content = read_file(str(fp))
                if content is None:
                    continue
                susp = check_content(content)
                h    = sha256_file(str(fp))
                if susp:
                    _print_finding(str(fp), susp)
                else:
                    print(f"  {color('[OK]   ', C.GREEN)} {color(str(fp), C.DIM)}")
                profile_findings.append({"path": str(fp), "hash": h, "suspicious": susp})
    except OSError:
        pass

    # SSH keys
    print()
    print(color("  ┌─ SSH AUTHORIZED KEYS & CONFIG", C.YELLOW + C.BOLD))
    ssh_findings: List[Dict] = []
    ssh_dirs: List[str] = ["/root/.ssh", "/etc/ssh"]

    try:
        for line in Path("/etc/passwd").read_text(errors="ignore").splitlines():
            parts = line.split(":")
            if len(parts) >= 6:
                home = parts[5]
                if home and Path(home).is_dir():
                    d = str(Path(home) / ".ssh")
                    if d not in ssh_dirs:
                        ssh_dirs.append(d)
    except OSError:
        pass

    for ssh_dir in ssh_dirs:
        d = Path(ssh_dir)
        if not d.is_dir():
            continue
        for fp in d.iterdir():
            if not fp.is_file():
                continue
            content = read_file(str(fp))
            if content is None:
                continue
            is_auth = "authorized_keys" in fp.name
            key_cnt = content.count("ssh-") + content.count("ecdsa-") + \
                      content.count("sk-ssh-")
            h    = sha256_file(str(fp))
            susp = check_content(content)

            extra = ""
            if is_auth and key_cnt > 0:
                extra = color(f"  ({key_cnt} key(s))", C.YELLOW)
            if is_auth and key_cnt > 5:
                susp = list(susp) + [f"many authorized keys ({key_cnt})"]

            # Warn about world-readable private key files
            try:
                mode = fp.stat().st_mode
                if not is_auth and "id_" in fp.name and (mode & 0o077):
                    susp = list(susp) + ["private key world/group readable"]
            except OSError:
                pass

            _print_finding(str(fp), susp, extra)
            ssh_findings.append({
                "path":      str(fp),
                "hash":      h,
                "key_count": key_cnt if is_auth else 0,
                "suspicious": susp,
            })

    if not ssh_findings:
        print(color("  [*] No SSH files found.", C.DIM))

    _log.info("Shell profiles: %d  SSH files: %d", len(profile_findings), len(ssh_findings))
    return {"Shell Profiles": profile_findings, "SSH Keys": ssh_findings}

# ═══════════════════════════════════════════════════════════════
#  4 — INIT.D AUDIT
# ═══════════════════════════════════════════════════════════════

def audit_initd() -> Dict[str, List]:
    initd = Path("/etc/init.d")
    print()
    print(color(f"  ┌─ LEGACY INIT SCRIPTS  ({initd})", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    if not initd.is_dir():
        print(color("  [*] /etc/init.d not found — skipping.", C.DIM))
        return {"Legacy Init.d": []}

    for fp in sorted(initd.iterdir()):
        if not fp.is_file():
            continue
        content = read_file(str(fp))
        if content is None:
            continue
        susp     = check_content(content)
        h        = sha256_file(str(fp))
        exec_bit = os.access(str(fp), os.X_OK)
        extra    = color("  [+x]", C.DIM) if exec_bit else ""
        _print_finding(str(fp), susp, extra)
        findings.append({
            "path":       str(fp),
            "hash":       h,
            "executable": exec_bit,
            "suspicious": susp,
        })

    if not findings:
        print(color("  [*] No scripts found.", C.DIM))

    _log.info("Init.d: %d scripts", len(findings))
    return {"Legacy Init.d": findings}

# ═══════════════════════════════════════════════════════════════
#  5 — RC.LOCAL AUDIT
# ═══════════════════════════════════════════════════════════════

def audit_rc_local() -> Dict[str, List]:
    rc = Path("/etc/rc.local")
    print()
    print(color(f"  ┌─ RC.LOCAL  ({rc})", C.YELLOW + C.BOLD))

    if not rc.exists():
        print(color("  [*] /etc/rc.local not found — skipping.", C.DIM))
        return {"rc.local": []}

    content = read_file(str(rc))
    if content is None:
        print(color("  [!] Cannot read /etc/rc.local.", C.ORANGE))
        return {"rc.local": []}

    susp     = check_content(content)
    h        = sha256_file(str(rc))
    exec_bit = os.access(str(rc), os.X_OK)
    extra    = color("  [executable]", C.YELLOW) if exec_bit else ""
    _print_finding(str(rc), susp, extra)

    if susp:
        print(color("  ┌─ CONTENT PREVIEW (first 12 lines):", C.DIM))
        for ln in content.splitlines()[:12]:
            print(color(f"    {ln[:100]}", C.DIM))

    _log.info("rc.local: susp=%s", bool(susp))
    return {"rc.local": [{
        "path":       str(rc),
        "hash":       h,
        "executable": exec_bit,
        "suspicious": susp,
        "preview":    content[:600] if susp else "",
    }]}

# ═══════════════════════════════════════════════════════════════
#  6 — KERNEL MODULES
# ═══════════════════════════════════════════════════════════════

def audit_kernel_modules() -> Dict[str, List]:
    print()
    print(color("  ┌─ LOADED KERNEL MODULES  (lsmod)", C.YELLOW + C.BOLD))
    findings: List[Dict] = []

    lsmod_out = run_cmd(["lsmod"])
    loaded: List[str] = []
    for line in lsmod_out.splitlines()[1:]:
        parts = line.split()
        if parts:
            loaded.append(parts[0])

    susp_loaded = check_modules(loaded)
    if susp_loaded:
        for m in susp_loaded:
            print(f"  {color('[ALERT]', C.RED + C.BOLD)} "
                  f"Suspicious module: {color(m, C.RED)}")
    else:
        print(color(f"  [OK] {len(loaded)} modules loaded — "
                    f"none match known rootkit signatures.", C.GREEN))

    findings.append({
        "type":      "loaded",
        "count":     len(loaded),
        "suspicious": susp_loaded,
        "sample":    loaded[:30],
    })

    # Check /proc/modules for hidden module discrepancy
    proc_mods: List[str] = []
    try:
        for ln in Path("/proc/modules").read_text().splitlines():
            p = ln.split()
            if p:
                proc_mods.append(p[0])
    except OSError:
        pass
    if proc_mods:
        hidden = sorted(set(proc_mods) - set(loaded))
        if hidden:
            print(color(f"  [!] Modules in /proc/modules but not lsmod: {hidden}", C.ORANGE))
            findings.append({"type": "hidden_discrepancy", "modules": hidden})

    # Auto-load configs
    print()
    print(color("  ┌─ AUTO-LOAD CONFIGS", C.YELLOW + C.BOLD))
    auto_paths: List[str] = ["/etc/modules"]
    mld = Path("/etc/modules-load.d")
    if mld.is_dir():
        auto_paths += [str(f) for f in mld.glob("*.conf")]

    for p_str in auto_paths:
        content = read_file(p_str)
        if not content:
            continue
        mods = [l.strip() for l in content.splitlines()
                if l.strip() and not l.startswith("#")]
        susp = check_modules(mods)
        h    = sha256_file(p_str)
        _print_finding(p_str, susp, color(f"  ({len(mods)} entries)", C.DIM))
        findings.append({"path": p_str, "hash": h, "modules": mods, "suspicious": susp})

    # modprobe.d
    mpd = Path("/etc/modprobe.d")
    if mpd.is_dir():
        print()
        print(color(f"  ┌─ MODPROBE.D  ({mpd})", C.YELLOW + C.BOLD))
        for fp in sorted(mpd.iterdir()):
            if not fp.is_file():
                continue
            content = read_file(str(fp))
            if content is None:
                continue
            susp = check_content(content)
            h    = sha256_file(str(fp))
            _print_finding(str(fp), susp)
            findings.append({"path": str(fp), "hash": h, "suspicious": susp})

    _log.info("Kernel modules: %d loaded, %d suspicious", len(loaded), len(susp_loaded))
    return {"Kernel Modules": findings}
