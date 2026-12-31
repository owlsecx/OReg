<h1 align="center">🦉 OReg</h1>

<p align="center"><b>Persistence Forensic Tool</b><br/>
cron · systemd · init.d · rc.local · SSH · profiles · kmods · SUID/SGID · at · autostart · LD_PRELOAD · sudoers · caps · PATH</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OReg/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED SECURITY TESTING USE ONLY.** OReg is read-only — it inspects the
> system and writes reports, never modifying persistence mechanisms. Requires root
> to read all sources. Audit only systems you own or are authorised to assess.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · standard library only — no dependencies.

OReg is a read-only **Linux persistence forensic** tool. It hunts the footholds
attackers plant for persistence and privilege escalation across **cron** (system
& user), **systemd** services and **timers**, **init.d**, **rc.local**, **SSH**
keys and **shell profiles**, **kernel modules**, **SUID/SGID** binaries, **at**
jobs, **XDG autostart**, **LD_PRELOAD / LD_LIBRARY_PATH**, **/etc/passwd &
shadow** anomalies, **sudoers**, **file capabilities** and **writable PATH**
entries. Each module flags suspicious indicators (world-writable paths, shells in
`/tmp` or `/dev/shm`, `curl|bash` one-liners, UID 0 extras, …), and results are
written as **TXT / JSON / CSV** (and optional **HTML**) reports. A **baseline**
capture/compare mode highlights drift between runs.

## 💭 Why I built this

After an incident the first question is "how is it staying resident?" — and the
answer could be any of a dozen mechanisms scattered across the filesystem. Running
`crontab`, `systemctl`, `find -perm`, `getcap` and a pile of greps by hand is slow
and easy to do incompletely under pressure. I wanted one read-only tool that sweeps
every common persistence and privesc vector, flags the suspicious entries, hashes
what it finds, and writes a report I can diff against a known-good baseline.

## ✨ Features

- **14 persistence vectors** — cron, systemd services & timers, init.d, rc.local, SSH/profiles, kmods, SUID/SGID, at, XDG autostart, LD_PRELOAD, passwd/shadow, sudoers, capabilities, writable PATH
- **Suspicious-indicator** flagging — commands in their context (network shells, `curl|bash`, programs in temporary folders, extra UID 0 accounts, world-writable folders, …)
- **Debian packages** — a file exactly as its package delivered it is not suspicious; one that was changed is
- **Accepted findings** — `--accept FILE` keeps known ones out of the count, they stay in the report
- **TXT / JSON / CSV** reports and a self-contained **HTML** page; per-module or `--full`. What could not be checked is named
- **Baseline** capture and compare for drift detection: added, removed, and changed content or rights
- File **hashing** for chain of custody; syslog + file logging
- Interactive menu TUI and a non-interactive CLI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OReg.git
cd OReg
pip install .        # stdlib only, no dependencies
# or: sudo python3 -m oreg
```

## 🚀 Usage

```bash
sudo OReg                       # interactive menu
sudo OReg --full                # run every module + TXT/JSON/CSV report
sudo OReg --full --html         # also write an HTML report
sudo OReg --audit cron          # a single module
sudo OReg --full --save-baseline        # capture a baseline
sudo OReg --full --compare-baseline     # what changed since then
sudo OReg --full --accept known.json    # findings you have looked at
sudo OReg --full --output /cases/host01 # choose the report directory
```

Exit code: 0 nothing suspicious, 3 suspicious findings or changes to the baseline,
1 error, 2 wrong option.

`known.json` is a list; `item` and `finding` may use `*` and `?`, `expires` is optional:

```json
[
  {"item": "/etc/sudoers.d/backup", "finding": "no password asked*", "reason": "nightly backup", "expires": "2027-06-30"}
]
```

## 🗂️ Project layout

A Python package (`oreg/`): `colours`, `logging_setup`, `indicators`, `utility`,
`banner_help`, `audits_scheduling_startup` (cron / systemd / shell+ssh / init.d /
rc.local / kmods / timers), `audits_binaries_identity` (suid / at / xdg / ld_preload /
passwd / sudoers / caps / path), `packages` (files as Debian delivered them), `accepted`, `report_writer`, `page`, `htmlkit`,
`v2_features` (baseline), `registry` (module map + menu items), `menu`, `cli_args`, `identity`, `interrupt` and
`entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OReg/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
