from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional, Set
import hashlib
import re
# Files as the installed Debian packages delivered them

_INFO     = Path("/var/lib/dpkg/info")
_CONFFILE = re.compile(r"^ (/\S.*?) ([0-9a-f]{32})(?: obsolete)?$", re.M)
_KNOWN: Dict[str, Set[str]] = {}
_READ = {"done": False}

def _canon(path: str) -> str:
    """/lib and /usr/lib are the same directory on a merged system."""
    return re.sub(r"^/usr/(?=(?:bin|sbin|lib\w*)/)", "/", path)

def _load() -> None:
    _READ["done"] = True
    try:
        status = (_INFO.parent / "status").read_text(encoding="utf-8", errors="replace")
        lists  = sorted(_INFO.glob("*.md5sums"))
    except OSError:
        return
    for path, digest in _CONFFILE.findall(status):
        _KNOWN.setdefault(_canon(path), set()).add(digest)
    for name in lists:
        try:
            for line in name.read_text(encoding="utf-8", errors="replace").splitlines():
                _KNOWN.setdefault(_canon("/" + line[34:]), set()).add(line[:32])
        except OSError:
            continue

def package_state(path: str) -> Optional[bool]:
    """True: exactly as its package delivered it. False: belongs to a package
    but was changed. None: no package knows it."""
    if not _READ["done"]:
        _load()
    try:
        real    = str(Path(path).resolve())
        digests = _KNOWN.get(_canon(real))
        if digests is None:
            return None
        h = hashlib.md5()
        with open(real, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        return h.hexdigest() in digests
    except (OSError, RuntimeError):
        return None

def have_packages() -> bool:
    if not _READ["done"]:
        _load()
    return bool(_KNOWN)
