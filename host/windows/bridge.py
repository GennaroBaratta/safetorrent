"""Trusted Windows side of the WSL pipe. No network service and no sample execution here."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from host.windows import evidence, ntfs, policy, sandbox


def exchange(**message: str) -> None:
    """Wait for a live WSL access probe or guest recheck. EOF is refusal."""
    print(json.dumps(message), flush=True)
    if sys.stdin.readline().strip() != "ok":
        raise ValueError("host_recheck_failed")


def collect(stage: Path, report: policy.Row) -> None:
    """Attach the same operation identity to every piece of evidence."""
    for row in report["files"]:
        path = stage / row["path"]
        row.update(
            operation=report["operation"],
            download=report["download"],
            policy=policy.VERSION,
            utc=datetime.now(timezone.utc).isoformat(),
            file_id=hashlib.sha256((row["path"] + "\0" + row["sha256"]).encode()).hexdigest(),
        )
        row["defender"] = evidence.scan(path)
        row["signature"] = {}
        ntfs.check(path, row)
        if row["defender"]["status"] == "no_threat_detected" and row["kind"] in {"exe", "msi", "dll"}:
            row["signature"] = evidence.signature(path)
        ntfs.check(path, row)


def confirm(report: policy.Row) -> bool:
    """Show every digest, including dependencies, in a non-reusable native prompt."""
    trial = report["action"] == "sandbox"
    verb = "Start a new Windows Sandbox trial" if trial else "Export this exact set to Windows"
    details = "\n\n".join(f"{r['path']}\nSHA-256 {r['sha256']}" for r in report["files"])
    if len(details) > 3000:
        raise ValueError("confirmation_too_large")
    return sandbox.ask(f"{verb}?\nGuest CLEAN. Host checks passed. Safety is not guaranteed.\n\n{details}")


def perform(request: policy.Row, report: policy.Row, stage: Path) -> None:
    """Use one decision for all callers and never promote a trial result."""
    action = report["action"]
    rows = report["files"]
    root = ntfs.copy(Path(request["source"]), stage, rows)
    begun = time.monotonic()
    collect(stage, report)
    report["sandbox"] = sandbox.capabilities()
    allowed = policy.decide(rows, request["guest"], request["pins"], report["sandbox"]["available"])
    report["allowed"] = allowed
    for row in rows:
        row["allowed"] = allowed
    if action == "verify":
        return
    if action not in allowed:
        raise ValueError("action_held")
    if action == "sandbox" and request.get("file_id") != rows[0]["file_id"]:
        raise ValueError("unknown_file_id")
    if action != "documents":
        report["confirmed"] = confirm(report)
        if not report["confirmed"]:
            raise ValueError("cancelled")
    for row in rows:
        evidence.reconfirm(stage / row["path"], row["defender"])
    exchange(recheck=report["operation"])
    if time.monotonic() - begun > 900 or not evidence.active(evidence.call("protection")):
        raise ValueError("evidence_expired")
    ntfs.tree(root, rows)
    if action == "sandbox":
        sandbox.trial(stage / rows[0]["path"], rows[0], report)
        return
    journal = stage.parent / (report["download"] + ".json")
    ntfs.publish(root, Path(request["destination"]), rows, journal)
    exchange(published=root.name)
    journal.unlink()
    report["published"] = True


def summary(report: policy.Row) -> dict[str, Any]:
    """Only compare stable decision evidence, not timestamps and scan identifiers."""
    return {
        f["path"]: [
            f["sha256"],
            f["reasons"],
            f["defender"]["status"],
            f["signature"].get("certificate"),
            f["signature"].get("trust"),
            f["signature"].get("revocation"),
            f["allowed"],
        ]
        for f in report["files"]
        if "allowed" in f
    }


def execute(request: policy.Row, report: policy.Row) -> None:
    """The verifier does not accept paths or executable commands from the UI."""
    if not re.fullmatch("[0-9a-f]{6,40}", request["download"]):
        raise ValueError("invalid_download_id")
    report.update(
        download=request["download"], guest=request["guest"], action=request["action"], files=request["files"]
    )
    with ntfs.workspace(Path(request["destination"]), report["operation"]) as stage:
        exchange(probe=str(stage))
        history = stage.parent / (report["download"] + ".history")
        previous = json.loads(history.read_text()) if history.exists() else {}
        try:
            perform(request, report, stage)
        finally:
            current = summary(report)
            if current:
                report["changed"] = [
                    p for p in sorted(previous.keys() | current.keys()) if previous.get(p) != current.get(p)
                ]
                ntfs.atomic_json(history, current)
            if "trial" in report:
                ntfs.atomic_json(stage.parent / (report["operation"] + ".trial"), report)


def main() -> int:
    """Print only structured, redacted results. Never accept a cached verdict."""
    report: policy.Row = {
        "schema": 1,
        "policy": policy.VERSION,
        "operation": uuid.uuid4().hex,
        "utc": datetime.now(timezone.utc).isoformat(),
        "allowed": [],
    }
    try:
        request = json.loads(sys.stdin.readline())
        if request["action"] == "check":
            report["sandbox"] = sandbox.capabilities()
            report["defender"] = evidence.call("protection")
            report["defender_ready"] = evidence.active(report["defender"])
            if not report["defender_ready"]:
                raise ValueError("defender_unavailable")
        else:
            execute(request, report)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        report["error"] = reason if re.fullmatch(r"[a-zA-Z_]+", reason) else "verification_failed"
        if isinstance(exc, FileExistsError):
            report["error"] = "destination_occupied"
        report["allowed"] = []
        for row in report.get("files", []):
            row["allowed"] = []
    print(json.dumps(report), flush=True)
    return int("error" in report)


if __name__ == "__main__":
    sys.exit(main())
