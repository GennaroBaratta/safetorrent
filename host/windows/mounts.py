"""Verify live WSL drive isolation without changing the distro."""

from __future__ import annotations

import configparser
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PROBE = """
import os,sys
if os.geteuid()==0 or os.geteuid()==int(sys.argv[1]):
    sys.exit(3)
for p in sys.argv[2:]:
    try:
        if os.access(p,os.W_OK|os.R_OK) or os.access(p,os.X_OK):
            sys.exit(2)
        fd=os.open(p,os.O_RDONLY)
    except PermissionError:
        continue
    else:
        os.close(fd)
        sys.exit(2)
print("denied")
"""


def configured(text: str) -> bool:
    """Recognize the required options without rewriting an existing automount section."""
    config = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
    config.read_string(text)
    opts = config.get("automount", "options", fallback="").strip('"').split(",")
    values = [s.strip() for s in opts]
    return len({v.split("=")[0] for v in values}) == len(values) and {"metadata", "umask=077", "fmask=077"}.issubset(
        values
    )


def drives() -> list[Path]:
    """List Windows drive mounts, refusing unaccounted DrvFs aliases."""
    roots = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        if right.startswith("drvfs ") or (right.startswith("9p ") and "aname=drvfs" in right):
            root = left.split()[4]
            if not re.fullmatch("/mnt/[a-z]", root):
                raise ValueError("unexpected DrvFs mount. Use a dedicated WSL distro with standard mounts")
            roots.append(Path(root))
    if Path("/mnt/c") not in roots:
        raise ValueError("cannot identify the Windows system drive mount")
    return roots


def denied(root: Path, folder: Path) -> None:
    """Both open and traversal must be denied to the actual VM user."""
    with tempfile.NamedTemporaryFile(dir=folder, prefix=".st-probe-") as marker:
        marker.write(b"SafeTorrent access check")
        marker.flush()
        marker.seek(0)
        if marker.read() != b"SafeTorrent access check":
            raise ValueError("sentinel unreadable by owner")
        check = subprocess.run(
            [
                "sudo",
                "-n",
                "-u",
                "safetorrent-vm",
                "--",
                "/usr/bin/python3",
                "-I",
                "-c",
                PROBE,
                str(os.getuid()),  # pylint: disable=no-member  # Only run by WSL.
                str(root),
                str(folder),
                marker.name,
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if check.returncode == 2:
            raise ValueError(f"VM user can access drive or staging on {root.name.upper()}:")
        if check.returncode or check.stdout.strip() != "denied":
            raise ValueError("cannot prove access denial as safetorrent-vm. Check sudo and the VM account")


def verify(extra: list[Path]) -> None:
    """Check all mounted drives and each live working directory."""
    if not configured(Path("/etc/wsl.conf").read_text()):
        raise ValueError("preserve [automount] options, add metadata,umask=077,fmask=077 and restart the lab distro")
    roots = drives()
    for root in roots:
        try:
            denied(root, root)
        except PermissionError:
            # Standard accounts may not create a file directly under C:\.
            denied(root, root / "Users" / "Public")
    for folder in extra:
        path = folder.resolve(strict=True)
        mount = next((r for r in roots if r in path.parents), None)
        if str(folder).startswith("/mnt/") and not mount:
            raise ValueError("destination is not on a verified Windows mount")
        denied(mount or path, path)


def main() -> int:
    """Fail closed on unreadable configuration, missing privilege or inconclusive probes."""
    try:
        if sys.argv[1:] == ["--configuration"]:
            if not configured(Path("/etc/wsl.conf").read_text()):
                raise ValueError("before setup, add metadata,umask=077,fmask=077 to [automount] in the lab distro")
        else:
            verify([Path(s) for s in sys.argv[1:]])
    except (OSError, ValueError, configparser.Error, subprocess.TimeoutExpired) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__ + " while testing Windows mount access"
        print(f"Drive isolation failed: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
