from __future__ import annotations

from typing import List, Tuple
import re
# Suspicious indicators

# Commands in their context. Words alone ("/bin/sh", "curl", "chroot") are in
# every start-up script and say nothing.
_SHELL = r"(?:/\S*/)?(?:ba|z|da|k|a)?sh\b"
_PROG  = rf"(?:{_SHELL}|(?:/\S*/)?(?:python[\d.]*|perl|ruby|php[\d.]*|node|lua)\b)"
_START = r"(?:^|[;&|(`\"'=]|\s-c\s+[\"']?|\b(?:exec|sudo|nohup|setsid|sh|bash|source|\.)\s)\s*[-@+!:]*"

PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [(name, re.compile(rx, re.I)) for name, rx in (
    ("network shell through /dev/tcp",        r"/dev/(?:tcp|udp)/[^\s/]+/\d+"),
    ("netcat that starts a program",          r"\b(?:nc|ncat|netcat)(?:\.\w+)?\b[^;|&\n]*\s-\w*[ec]\s*\S*sh\b"),
    ("socat that starts a program",           r"\bsocat\b.*\b(?:exec|system):"),
    ("telnet session piped into a shell",     rf"\btelnet\b[^\n]*\|\s*{_SHELL}"),
    ("interactive shell with redirected output", rf"{_SHELL}\s+-i\b[^\n]*(?:>&|<&|\|)"),
    ("named pipe feeding a shell",            rf"\bmkfifo\b.*{_SHELL}|\bmkfifo\b.*\b(?:nc|ncat|netcat)\b"),
    ("downloads a program and runs it",       rf"\b(?:curl|wget|fetch)\b[^\n;]*\|\s*(?:sudo\s+)?{_PROG}|{_PROG}\s+(?:-c\s+)?[\"']?[<$]\((?:curl|wget)\b"),
    ("downloads into a temporary folder",     r"\b(?:curl|wget)\b[^\n]*(?:/tmp/|/var/tmp/|/dev/shm/)"),
    ("decodes hidden text and runs it",       rf"\b(?:base64|base32|xxd|openssl)\b[^\n]*\s-(?:d|-decode|r|D)\b[^\n]*\|\s*(?:sudo\s+)?{_PROG}|\beval\b[^\n]*\b(?:base64|xxd)\b"),
    ("inline script with network or system calls", r"\b(?:python[\d.]*|perl|ruby|php[\d.]*|lua|node)\s+(?:-\w+\s+)*-\w*[cer]\s*[\"'].*(?:socket|exec|system|base64|urllib|popen|spawn|eval|b64decode)"),
    ("program in a temporary folder",         rf"(?m){_START}(?:/tmp|/var/tmp|/dev/shm)/[^\s;|&\"'>]+"),
    ("library loaded into every program",     r"\bLD_PRELOAD\s*=\s*[\"']?[^\s\"']"),
    ("libraries from a temporary folder",     r"\bLD_LIBRARY_PATH\s*=\s*\S*(?:/tmp|/var/tmp|/dev/shm)"),
    ("gives a program SUID rights",           r"\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*\+[rwx]*s|[2467]\d{3}\b)[^\n]*"),
    ("attack framework",                      r"\b(?:msfvenom|msfconsole|metasploit|meterpreter|[RL]HOST=)"),
)]

# five time fields (and a user) in front of the command of a cron line
_CRON = re.compile(r"^\s*(?:@\w+|(?:[\d*/,\-a-zA-Z]+\s+){5})\s*(?:[a-z_][\w-]*\s+(?=/))?(.+)$")

def _code(text: str) -> str:
    """The lines without comments, continued lines joined."""
    joined = re.sub(r"\\\r?\n[ \t]*", " ", text)
    return "\n".join(line for line in joined.splitlines() if not re.match(r"\s*(?:#|;|//)", line))

def check_content(text: str, cron: bool = False) -> List[str]:
    """What in a script, unit or configuration looks like a foothold."""
    code = _code(text)
    if cron:
        code = "\n".join(m.group(1) if (m := _CRON.match(line)) else line for line in code.splitlines())
    return [name for name, rx in PATTERNS if rx.search(code)]

SUSP_MODULES: List[str] = [
    "diamorphine", "rootkit", "hidepid", "brootkit", "suckit",
    "adore_ng", "kbeast", "r77", "libprocesshider", "nethide",
    "azazel", "jynx", "vlany", "knark", "rexedcs",
    "modhide", "synaptics_hide", "rkspray", "reptile",
]

def check_modules(names: List[str]) -> List[str]:
    return sorted({n for n in names for s in SUSP_MODULES if s in n.lower().replace("-", "_")})

# programs that Linux distributions install with SUID or SGID
KNOWN_SUID: frozenset = frozenset("""
sudo sudoedit su passwd mount umount newgrp chsh chfn gpasswd pkexec chage expiry crontab at ping ping6 write wall
bsd-write fusermount fusermount3 newuidmap newgidmap ssh-agent ssh-keysign dbus-daemon-launch-helper
polkit-agent-helper-1 unix_chkpwd pam_extrausers_chkpwd pppd exim4 postdrop postqueue sendmail mount.nfs mount.cifs
mount.ecryptfs_private ntfs-3g plocate mlocate locate dotlockfile dotlock.mailutils procmail lockfile screen utempter
Xorg.wrap chrome-sandbox chrome_sandbox dumpcap traceroute6.iputils arping mtr-packet netreport nvidia-modprobe
usernetctl snap-confine w3mimgdisplay zuluCrypt-cli zuluMount-cli camel-lock-helper-1.2 dmcrypt-get-device pinger
VBoxHeadless VirtualBoxVM VBoxNetAdpCtl VBoxNetDHCP VBoxNetNAT VBoxSDL VBoxVolInfo bwrap firejail doas sg
""".split())

# a shell or a tool that reads and writes files gives everybody root with SUID
ESCAPE: frozenset = frozenset("""
bash sh dash zsh ksh mksh fish csh tcsh busybox env find vim vi vim.basic vim.tiny nvim nano ed emacs less more man awk
gawk mawk nawk sed perl ruby lua node php gdb strace ltrace nmap tar cp mv dd cat tee install rsync zip unzip socat nc ncat
curl wget docker systemctl taskset nice nohup time timeout xargs watch chmod chown chroot openssl base64 xxd rpm dpkg apt
""".split())

def is_escape(name: str) -> bool:
    return name in ESCAPE or re.fullmatch(r"(?:python|perl|ruby|lua|php|node)[\d.]*", name) is not None
