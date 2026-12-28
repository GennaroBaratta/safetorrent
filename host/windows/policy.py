"""Pure host policy. Decisions are evaluated from fresh evidence, never from saved reports."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

VERSION = "windows-1"
SIGNATURE = "windows_signature_required"
MAX_AGE = 72 * 3600
RESERVED = re.compile(r"(?i)(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³])")
Row = dict[str, Any]


def fresh(seconds: float) -> bool:
    """Reject future or stale definitions."""
    return 0 <= seconds <= MAX_AGE


def component(name: str) -> None:
    """Require one unambiguous Windows name. Reject possible DOS aliases too."""
    if (
        not name
        or name.endswith((".", " "))
        or name != unicodedata.normalize("NFC", name)
        or RESERVED.fullmatch(name.split(".", maxsplit=1)[0].rstrip())
        or re.search(r'[<>:"/\\|?*]|~[0-9]', name)
        or any(unicodedata.category(c).startswith("C") for c in name)
    ):
        raise ValueError("ambiguous_windows_name")


def paths(names: list[str]) -> None:
    """Check all file and directory prefixes, including case collisions."""
    seen: dict[str, tuple[str, bool]] = {}
    for name in names:
        parts = name.split("/")
        for i, part in enumerate(parts, 1):
            component(part)
            prefix = "/".join(parts[:i])
            key = prefix.upper().casefold()
            directory = i < len(parts)
            if key in seen and (not directory or seen[key] != (prefix, True)):
                raise ValueError("windows_collision")
            seen[key] = (prefix, directory)


def mapping(names: list[str], final: str) -> dict[str, str]:
    """Mirror final_name before creating anything on NTFS."""
    component(final)
    paths(names)
    one = len({p.split("/")[0] for p in names}) == 1
    mapped = {p: final + p[len(p.split("/")[0]) :] if one else final + "/" + p for p in names}
    paths(list(mapped.values()))
    return mapped


def origin(row: Row, pin: Row) -> list[str]:
    """Each supplied constraint is binding and at least one must be present."""
    if not pin or not isinstance(pin, dict) or set(pin) - {"publisher", "sha256"}:
        return ["origin_missing"]
    errors = []
    if "publisher" in pin and (not pin["publisher"] or row["signature"].get("publisher") != pin["publisher"]):
        errors.append("publisher_mismatch")
    if "sha256" in pin and pin["sha256"] != row["sha256"]:
        errors.append("digest_mismatch")
    return errors


def failures(row: Row, pins: Row) -> list[str]:
    """Only native trust can satisfy the provisional host finding."""
    reasons = list(row["host"])
    state = row["defender"].get("status")
    if state != "no_threat_detected":
        reasons.append("defender_" + str(state))
    if row["kind"] == "document":
        return reasons
    if row["kind"] not in ("exe", "msi", "dll"):
        return [*reasons, "unsupported_content"]
    sig = row["signature"]
    problems = origin(row, pins.get(row["path"], {}))
    if sig.get("trust") != "valid" or sig.get("type") != "Authenticode" or sig.get("revocation") != "checked":
        problems.append("signature_unverified")
    if not problems and SIGNATURE in reasons:
        reasons.remove(SIGNATURE)
    return reasons + problems


def decide(files: list[Row], guest: str, pins: Row, sandbox: bool) -> list[str]:
    """Return possible actions. A manual action still requires fresh native confirmation."""
    kinds = {f["kind"] for f in files}
    for row in files:
        row["reasons"] = failures(row, pins)
        if row["kind"] in {"exe", "msi", "dll"}:
            row["origin"] = origin(row, pins.get(row["path"], {})) or ["matched"]
        if guest != "CLEAN":
            row["reasons"].append("guest_not_clean")
        if "dll" in kinds and not kinds & {"exe", "msi"}:
            row["reasons"].append("missing_installer")
    if not files or any(f["reasons"] for f in files):
        return []
    if kinds == {"document"}:
        return ["documents"]
    if sandbox and len(files) == 1 and kinds == {"exe"}:
        return ["program", "sandbox"]
    return ["program"]
