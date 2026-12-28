"""Fixed native adapter protocol and fail-closed evidence interpretation."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from host.windows import policy

SCRIPT = Path(__file__).with_name("native.ps1")


def call(action: str, path: Path | str | None = None, timeout: int = 90, *, first: int = 0) -> dict[str, Any]:
    """Run a bounded Windows PowerShell process without profiles or command interpolation."""
    exe = Path(os.environ["SYSTEMROOT"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run(
        [str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(SCRIPT)],
        input=json.dumps({"action": action, "path": str(path), "first": first}).encode("ascii"),
        capture_output=True,
        check=True,
        timeout=timeout,
        cwd=exe.parent,
    )
    data = json.loads(result.stdout.decode("utf-8-sig"))
    if not isinstance(data, dict):
        raise ValueError("invalid_native_evidence")
    return data


def active(mp: policy.Row) -> bool:
    """Require enabled protection, dated definitions and version evidence."""
    return bool(
        mp.get("active") is True
        and mp.get("engine")
        and mp.get("definitions")
        and mp.get("updated")
        and policy.fresh(mp["age"])
    )


def correlate(data: policy.Row) -> policy.Row:
    """A unique exact-file custom scan must finish after its own start."""
    events = data["events"]
    ids = {e["id"] for e in events}
    # Refuse even a concurrent alert not safely attributable to another target.
    for numbers, state in (({1007, 1117}, "remediated"), ({1006, 1008, 1116, 1118, 1119}, "detected")):
        if ids & numbers:
            return {"status": state, "attribution": "scan_window"}
    if data["failed"]:
        return {"status": "error"}
    starts = [e for e in events if e["id"] == 1000 and e["exact"] and e.get("scan")]
    if len(starts) != 1:
        return {"status": "incomplete"}
    start = starts[0]
    related = [e for e in events if e["scan"] == start["scan"] and e["record"] > start["record"]]
    if len(related) != 1 or related[0]["id"] != 1001 or ids & {1002, 1005} or not active(data["protection"]):
        return {"status": "incomplete"}
    return {
        "status": "no_threat_detected",
        "scan": start["scan"],
        "start": start["record"],
        "end": related[0]["record"],
        "protection": data["protection"],
    }


def scan(path: Path) -> policy.Row:
    """Scan precisely one staged file. Never terminate the Defender service or its scans."""
    try:
        if not active(call("protection")):
            return {"status": "unavailable"}
        return correlate(call("scan", path, 300))
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except (OSError, subprocess.CalledProcessError):
        return {"status": "unavailable"}
    except (KeyError, ValueError, TypeError):
        return {"status": "incomplete"}


def reconfirm(path: Path, previous: policy.Row) -> None:
    """Reopen the event window after operator consent and reject late alerts or lost evidence."""
    result = correlate(call("events", path, first=int(previous["start"]) - 1))
    if result["status"] != "no_threat_detected" or any(
        result[field] != previous[field] for field in ("scan", "start", "end")
    ):
        raise ValueError("defender_evidence_changed")


def interpret(info: policy.Row) -> policy.Row:
    """Do not mix catalog metadata with a file policy decision."""
    code = info["code"]
    trust, revocation = {
        "800B0100": ("unsigned", "unknown"),
        "80096010": ("tampered", "unknown"),
        "800B010C": ("revoked", "revoked"),
        "80092010": ("revoked", "revoked"),
        "80092013": ("unverified", "offline"),
        "800B010E": ("unverified", "unknown"),
    }.get(code, ("invalid", "unknown"))
    if info.get("type") == "Catalog":
        trust = "unsupported_catalog"
    elif (
        code == "00000000"
        and info.get("matches") is True
        and info.get("status") == "Valid"
        and info.get("codeSigning") is True
        and info.get("type") == "Authenticode"
    ):
        trust, revocation = "valid", "checked"
    return {**info, "trust": trust, "revocation": revocation}


def signature(path: Path) -> policy.Row:
    """Read the embedded signature with revocation checking and no trust UI."""
    try:
        return interpret(call("signature", path))
    except (OSError, subprocess.SubprocessError, KeyError, ValueError):
        return {"trust": "unavailable", "revocation": "unknown"}
