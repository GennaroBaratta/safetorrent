"""Build a verified inventory inside Bubblewrap before Windows interop is possible."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from host import programs, recheck, verify_manifest
from host.windows import policy

OLE = bytes.fromhex("d0cf11e0a1b11ae1")


def installer(path: Path, ext: str, head: bytes) -> bool:
    """Distinguish PE images by COFF flags and Windows Installer by storage class."""
    with path.open("rb") as stream:
        if ext in ("exe", "dll") and head.startswith(b"MZ"):
            stream.seek(int.from_bytes(head[60:64], "little"))
            header = stream.read(24)
            flags = int.from_bytes(header[22:24], "little")
            return header.startswith(b"PE\0\0") and bool(flags & 2) and bool(flags & 0x2000) == (ext == "dll")
        if ext == "msi" and head.startswith(OLE):
            shift = int.from_bytes(head[30:32], "little")
            if shift in (9, 12):
                sector = int.from_bytes(head[48:52], "little")
                stream.seek(((1 + sector) << shift) + 80)
                return stream.read(16) == bytes.fromhex("84100c0000000000c000000000000046")
    return False


def kind(path: Path, original: str, final: str) -> str:
    """Recognize software even across a rename. Never accept disguised executables."""
    import stguest as st

    ext = st.ext_of(final)
    head = st.read_head(path)
    if ext == st.ext_of(original) and installer(path, ext, head):
        return str(ext)
    if head.startswith((*programs.PROGRAM_MAGIC, *programs.VM_ONLY, OLE, b"MSCF")) or any(
        programs.is_program_name(n)
        or st.ext_of(n) in st.ARCHIVES
        or st.ext_of(n) in {"dll", "iso", "img", "bin", "sys", "ps1", "lnk", "docm", "xlsm", "pptm"}
        or re.fullmatch(r"(?i)(?:[rz]\d\d|\d{3})", st.ext_of(n))
        for n in (original, final)
    ):
        return "unsupported"
    if st.head_kind(head) == "archive" and ext not in st.ZIP_DOCUMENTS:
        return "unsupported"
    with path.open("rb") as stream:
        if programs.holds_program(stream, final) or st.container_kind(path) == "image":
            return "unsupported"
    return "document"


def inventory(stage: Path, manifest: Path, name: str) -> list[dict[str, Any]]:
    """Rename exactly once, recheck the complete tree and bind host findings to files."""
    if not programs.WINDOWS or not recheck.WINDOWS:
        raise ValueError("requires_windows_rules")
    entries = verify_manifest.load(str(manifest))
    mapping = policy.mapping(list(entries), name)
    roots = list(stage.iterdir())
    if not entries or len(roots) > len(entries):
        raise ValueError("unexpected_root")
    if len(roots) == 1:
        roots[0].rename(stage / name)
    else:
        temp = stage / ".wrap"
        temp.mkdir()
        for root in roots:
            root.rename(temp / root.name)
        temp.rename(stage / name)
    expected = set(mapping.values())
    dirs = {str(d) for n in expected for d in Path(n).parents if str(d) != "."}
    if {str(p.relative_to(stage)) for p in stage.rglob("*")} != expected | dirs:
        raise ValueError("unexpected_tree")
    blockers = recheck.blocking(recheck.recheck(stage, name))
    rows = []
    for source, rel in sorted(mapping.items()):
        path = stage / rel
        size, digest = entries[source]
        if (
            path.is_symlink()
            or path.stat().st_nlink != 1
            or path.stat().st_size != size
            or verify_manifest.sha256(str(path)) != digest
        ):
            raise ValueError("identity_changed")
        reasons = [f.get("code", "host_block") for f in blockers if f["path"] == rel or f["path"] not in expected]
        rows.append(
            {
                "original": source,
                "path": rel,
                "size": size,
                "sha256": digest,
                "host": reasons,
                "kind": kind(path, source, rel),
            }
        )
    return rows


if __name__ == "__main__":
    try:
        print(json.dumps(inventory(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])))
    except (ValueError, OSError, RuntimeError) as error:
        sys.exit(
            "Windows inventory refused: " + (str(error) if isinstance(error, ValueError) else type(error).__name__)
        )
