from __future__ import annotations

from pathlib import Path
from typing import List

# ═══════════════════════════════════════════════════════════════
# Suspicious indicators
# ═══════════════════════════════════════════════════════════════


SUSP_KEYWORDS: List[str] = [
    "nc -e", "ncat -e", "bash -i", "sh -i",
    "base64 -d", "base64 -",
    "curl ", "wget ",
    "python -c", "python3 -c", "python2 -c",
    "php -r", "perl -e", "ruby -e",
    "socat", "telnet", "ncat", "/dev/tcp", "/dev/udp", "netcat",
    "reverse shell", "bind shell",
    "whoami", "id;", "uname -a",
    "chmod +x", "chmod 777", "chown root", "chown 0",
    "/bin/sh", "/bin/bash",
    "0.0.0.0", "RHOST", "LHOST",
    "msfvenom", "msfconsole", "metasploit",
    "mkfifo", "/tmp/.", "eval(", "exec(",
    "os.system", "subprocess.call", "subprocess.Popen",
    "LD_PRELOAD", "LD_LIBRARY_PATH",
    "ptrace", "strace", "ltrace",
    "nsenter", "unshare", "chroot",
    "setuid", "setgid", "capset",
    "xterm -display", "xdotool",
]

SUSP_MODULES: List[str] = [
    "diamorphine", "rootkit", "hidepid", "brootkit", "suckit",
    "adore-ng", "kbeast", "r77", "libprocesshider", "nethide",
    "azazel", "jynx", "vlany", "knark", "rexedcs",
    "modhide", "synaptics_hide", "rkspray",
]

KNOWN_SUID: frozenset = frozenset({
    "/usr/bin/sudo", "/usr/bin/su", "/bin/su",
    "/usr/bin/passwd", "/bin/passwd",
    "/usr/bin/mount", "/bin/mount",
    "/usr/bin/umount", "/bin/umount",
    "/usr/bin/newgrp", "/usr/bin/chsh",
    "/usr/bin/chfn", "/usr/bin/gpasswd",
    "/usr/bin/pkexec",
    "/usr/lib/openssh/ssh-keysign",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/bin/crontab", "/usr/bin/at",
    "/bin/ping", "/usr/bin/ping",
    "/sbin/unix_chkpwd", "/usr/sbin/unix_chkpwd",
    "/usr/bin/write", "/usr/bin/wall",
    "/usr/bin/expiry", "/usr/bin/chage",
    "/usr/lib/policykit-1/polkit-agent-helper-1",
    "/snap/core",  # snap managed — prefix match below
})

REPORT_DIR = Path("oreg_reports")
