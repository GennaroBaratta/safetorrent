"""Non-elevated Windows 11 acceptance entry point. Evidence stays in .qa."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from host.windows import bridge, evidence, ntfs, policy, sandbox

ROOT = Path(__file__).resolve().parents[1]
QA = ROOT / ".qa"
FIXTURES = QA / "fixtures"
PINS = json.loads(Path(__file__).with_name("windows-fixtures.json").read_text())
MODES = {"E2E", "StartHold", "ResumeHold", "Sandbox"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fixtures():
    """Fetch only pinned release assets, without executing or installing them."""
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for pin in PINS.values():
        asset = FIXTURES / pin["url"].split("/")[-1]
        if not asset.exists():
            with urllib.request.urlopen(pin["url"], timeout=120) as response, asset.open("xb") as dst:
                shutil.copyfileobj(response, dst)
        require(ntfs.digest(asset) == pin.get("archive_sha256", pin["sha256"]), "asset_hash_mismatch")
        target = FIXTURES / pin["name"]
        if asset != target and not target.exists():
            with zipfile.ZipFile(asset) as archive, target.open("xb") as output:
                output.write(archive.read("bin/gh.exe"))
        require(ntfs.digest(target) == pin["sha256"], "fixture_hash_mismatch")
    return "Three pinned assets verified"


def row(path, kind):
    return {
        "path": path.name,
        "original": path.name,
        "size": path.stat().st_size,
        "sha256": ntfs.digest(path),
        "kind": kind,
        "host": [policy.SIGNATURE] if kind != "document" else [],
    }


def native(case):
    """Exercise real components on private copies. No native test starts a sample."""
    with tempfile.TemporaryDirectory(dir=QA) as d:
        root = Path(d)
        stage = root / "stage"
        evidence.call("private", stage)
        output = root / "published"
        output.mkdir()
        ntfs.volume(output)
        if case == "W05":
            harmless = stage / "unsigned.exe"
            harmless.write_bytes(b"Not a program. SafeTorrent signature test.")
            sig = evidence.signature(harmless)
            require(sig["trust"] in {"unsigned", "invalid"}, "unsigned_file_not_held")
            return sig
        if case in PINS:
            pin = PINS[case]
            file = FIXTURES / pin["name"]
            require(ntfs.digest(file) == pin["sha256"], "fixture_hash_mismatch")
            entry = row(file, file.suffix[1:])
            pins = {file.name: {"sha256": pin["sha256"], "publisher": pin["publisher"]}}
        else:
            file = root / "benign [1] & notes.txt"
            file.write_text("SafeTorrent acceptance, no executable content.")
            entry = row(file, "document")
            pins = {}
        copy = ntfs.copy(file.parent, stage, [entry])
        if case == "W09":
            return interruption(copy, output, entry)
        report = {"operation": root.name, "download": "abcdef0123", "files": [entry]}
        bridge.collect(stage, report)
        evidence.reconfirm(copy, entry["defender"])
        actions = policy.decide([entry], "CLEAN", pins, False)
        require(actions == (["program"] if pins else ["documents"]), "unexpected_native_hold")
        if not pins:
            ntfs.publish(copy, output, [entry], root / "journal")
            ntfs.check(output / file.name, entry)
            require(not list(stage.iterdir()), "staging_residue")
        return {"evidence": entry, "simulated_guest": "CLEAN", "document_exported": not pins}


def interruption(copy, output, entry):
    """Exercise actual NTFS refusal and post-rename recovery."""
    key = output.parent / "journal"
    dest = output / copy.name
    dest.write_bytes(b"occupied")
    try:
        ntfs.publish(copy, output, [entry], key)
    except FileExistsError:
        require(dest.read_bytes() == b"occupied", "overwritten")
    else:
        raise ValueError("occupied_destination_accepted")
    dest.unlink()
    ntfs.publish(copy, output, [entry], key)
    recovery = copy.parent
    new = ntfs.copy(output, recovery, [entry])
    ntfs.publish(new, output, [entry], key)
    ntfs.check(dest, entry)
    for path in (Path(str(new) + ":untrusted"), Path(str(new) + ntfs.ZONE), new):
        path.write_bytes(b"changed")
        try:
            ntfs.check(new, entry)
        except ValueError:
            if path != new:
                path.unlink()
                if path.name.endswith(ntfs.ZONE):
                    path.write_bytes(ntfs.MARK)
        else:
            raise ValueError("mutation_accepted")
    return "Collision refused, journal replayed, unexpected ADS, changed mark and changed data rejected"


def fast():
    suite = unittest.TestSuite()
    for module in ("policy", "evidence", "flow"):
        suite.addTests(
            unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_windows_" + module + ".py")
        )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    require(result.wasSuccessful(), "unit_failure")
    return {"tests": result.testsRun, "skipped": len(result.skipped)}


def wsl(distro, mode, run):
    """Run only the diagnostic or the dedicated WSL lab harness."""
    command = ["wsl.exe", "-d", distro, "--exec", "/bin/bash", "./safetorrent", "windows-check"]
    if mode == "Receipt":
        command = [*command[:4], "/usr/bin/python3", "-I", "e2e/windows_receipt.py"]
    elif mode != "Preflight":
        command = [*command[:4], "/usr/bin/python3", "-I", "e2e/windows_lab.py", mode, run]
    result = subprocess.run(command, capture_output=True, timeout=10800, check=False)
    if mode == "Preflight":
        for line in result.stderr.decode(errors="replace").splitlines():
            if line.startswith("Drive isolation failed") or "Missing Lima" in line:
                print(line)
        require(result.returncode == 0, "WSL_prerequisites_unverified")
        return "Live WSL and host checks passed"
    require(result.returncode == 0, "lab_flow_failed")
    return json.loads(result.stdout.splitlines()[-1])


def attempt(report, case, kind, expected, fn):
    started = time.monotonic()
    record = {"case": case, "type": kind, "expected": expected}
    try:
        record.update(observed=fn(), status="PASS")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        code = str(error) if re.fullmatch("[a-zA-Z_]+", str(error)) else type(error).__name__
        blocked = code in {
            "WSL_prerequisites_unverified",
            "FileNotFoundError",
            "sandbox_unavailable",
            "protection_unavailable",
        }
        record.update(observed=code, status="BLOCKED" if blocked else "FAIL")
    record["seconds"] = round(time.monotonic() - started, 3)
    report["cases"].append(record)
    print(
        case,
        record["status"],
        record["seconds"],
        "s",
        record["observed"] if record["status"] != "PASS" else "",
        flush=True,
    )


def preflight(report, distro, run):
    require(evidence.active(report["defender"]), "protection_unavailable")
    ntfs.volume(QA)
    return wsl(distro, "Preflight", run)


def main(mode, distro, run):
    QA.mkdir(exist_ok=True)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    version = subprocess.run(["wsl.exe", "--version"], capture_output=True, check=False).stdout
    report = {
        "schema": 1,
        "sha": head,
        "mode": mode,
        "run": run,
        "utc": datetime.now(timezone.utc).isoformat(),
        "command": f"./e2e/windows.ps1 -Mode {mode} -Distro {distro} -RunId {run}",
        "wsl": version.decode("utf-16le", errors="replace").splitlines()[:2],
        "cases": [],
    }
    if mode == "Fast":
        attempt(report, "W05-W12", "simulated", "All portable Windows tests pass", fast)
    elif mode == "Receipt":
        attempt(
            report,
            "W02/W03/W04/W10",
            "WSL receipt",
            "Confined tar, manifest, type and hash",
            lambda: wsl(distro, mode, run),
        )
    elif mode == "Fixtures":
        attempt(report, "W03/W04/W10", "fixture", "Pinned files available", fixtures)
    else:
        report["sandbox"] = sandbox.capabilities()
        try:
            report["defender"] = evidence.call("protection")
        except (OSError, subprocess.SubprocessError, ValueError):
            report["defender"] = {"active": False}
        if mode == "Native":
            for case in ("W02", "W03", "W04", "W05", "W09", "W10"):
                attempt(
                    report,
                    case,
                    "native",
                    {
                        "W02": "Scan a document and verify its published Internet marker",
                        "W05": "Reject unsigned placeholder data",
                        "W09": "Refuse collisions and mutations, replay the journal",
                    }.get(case, "Verify pinned fixture and signature without execution"),
                    lambda c=case: native(c),
                )
        else:
            attempt(
                report,
                "W01",
                "preflight",
                "Working Windows, NTFS and guarded WSL VM",
                lambda: preflight(report, distro, run),
            )
            if mode in {"Sandbox", "Preflight"}:
                attempt(
                    report,
                    "W10",
                    "preflight",
                    "Windows Sandbox CLI ready",
                    lambda: require(report["sandbox"]["available"], "sandbox_unavailable"),
                )
            if mode in MODES and all(r["status"] == "PASS" for r in report["cases"]):
                attempt(report, mode, "E2E", "Lab flow completes", lambda: wsl(distro, mode, run))
    out = QA / f"{mode}-{run}.json"
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(".qa/" + out.name)
    return int(any(r["status"] != "PASS" for r in report["cases"]))


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
