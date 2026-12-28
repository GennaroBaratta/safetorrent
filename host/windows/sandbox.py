"""Windows Sandbox lifecycle. A trial has no reference to release or verdict state."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from host.windows import evidence, ntfs, policy

DISABLED = ("Networking", "ClipboardRedirection", "AudioInput", "VideoInput", "PrinterRedirection", "vGPU")
GUEST = r"C:\SafeTorrent"
GUID = re.compile(r"(?i)\b[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\b")
# No paths, commands or arguments from the browser, VM or file name.
CHECK = r"""
$ErrorActionPreference='Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or
    [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) { exit 10 }
if ((Get-NetAdapter | Where-Object Status -eq 'Up') -or
    (Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0'))) { exit 11 }
if ((Get-Clipboard -Raw) -or (Test-Path '\\tsclient\C')) { exit 12 }
if (Get-Printer | Where-Object PortName -like 'TS*') { exit 13 }
if (Get-PnpDevice -PresentOnly | Where-Object Class -in @('Camera','Image','AudioEndpoint')) { exit 14 }
if (Get-CimInstance Win32_VideoController | Where-Object AdapterCompatibility -notlike 'Microsoft*') { exit 15 }
if ((Get-ChildItem C:\SafeTorrent -Force).Count -ne 1) { exit 16 }
try { [IO.File]::WriteAllText('C:\SafeTorrent\probe.txt','probe'); exit 17 }
catch [UnauthorizedAccessException] {}
if (Test-Path C:\SafeTorrent-test) { exit 18 }
New-Item -ItemType Directory -Path C:\SafeTorrent-test | Out-Null
Copy-Item -LiteralPath 'C:\SafeTorrent\sample.exe' -Destination 'C:\SafeTorrent-test\sample.exe'
if ((Get-FileHash -LiteralPath C:\SafeTorrent-test\sample.exe -Algorithm SHA256).Hash -ne 'DIGEST') { exit 19 }
exit 37
"""
RUN = r"""
$ErrorActionPreference='Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or
    [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) { exit 10 }
if ((Get-FileHash -LiteralPath C:\SafeTorrent-test\sample.exe -Algorithm SHA256).Hash -ne 'DIGEST') { exit 19 }
$p=Start-Process -FilePath 'C:\SafeTorrent-test\sample.exe' -WorkingDirectory 'C:\SafeTorrent-test' -Wait -PassThru
exit $p.ExitCode
"""


def config(folder: Path) -> str:
    """One read-only mapping and no logon command."""
    root = ET.Element("Configuration")
    for option in DISABLED:
        ET.SubElement(root, option).text = "Disable"
    ET.SubElement(root, "ProtectedClient").text = "Enable"
    share = ET.SubElement(ET.SubElement(root, "MappedFolders"), "MappedFolder")
    for key, value in (("HostFolder", str(folder)), ("SandboxFolder", GUEST), ("ReadOnly", "true")):
        ET.SubElement(share, key).text = value
    return ET.tostring(root, encoding="unicode")


def ask(text: str) -> bool:
    """Default to No. Consent lives only inside this Windows process."""
    return evidence.call("confirm", text, timeout=120).get("yes") is True


def cli() -> Path:
    """Resolve the installed system binary or Windows app execution alias."""
    for path in (
        Path(os.environ["SYSTEMROOT"]) / "System32/wsb.exe",
        Path(os.environ["LOCALAPPDATA"]) / "Microsoft/WindowsApps/wsb.exe",
    ):
        if path.is_file():
            return path
    raise FileNotFoundError("wsb_missing")


def wsb(*args: str, timeout: int = 30, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    """The host starts only the Windows Sandbox CLI."""
    return subprocess.run(
        [str(cli()), *args], capture_output=True, check=check, timeout=timeout, stdin=subprocess.DEVNULL
    )


def capabilities() -> policy.Row:
    """Do not offer trials on old or ambiguous installations."""
    try:
        info = evidence.call("platform")
        ready = (
            info["build"] >= 26100
            and info["edition"].startswith(("Professional", "Enterprise", "Education"))
            and all(info[k] for k in ("interactive", "feature", "hypervisor"))
        )
        if ready:
            for verb, options in (
                ("start", ("--config", "--id")),
                ("connect", ("--id",)),
                ("exec", ("--run-as", "ExistingLogin", "--command")),
                ("stop", ("--id",)),
            ):
                help_text = wsb(verb, "--help").stdout.decode("utf-8-sig")
                ready = ready and all(opt in help_text for opt in options)
            sessions()
        return {**info, "available": ready}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return {"available": False, "reason": "wsb_capabilities_unverified"}


def sessions() -> set[str]:
    """Treat unreadable inventory as a failure, never an empty inventory."""
    data = json.loads(wsb("list", "--raw").stdout)
    ids = set(GUID.findall(json.dumps(data).lower()))
    if not isinstance(data, (dict, list)) or (data and not ids):
        raise ValueError("wsb_list_unverified")
    return ids


def guest(instance: str, script: str, digest: str, timeout: int) -> int:
    """Read only the documented process exit code. The payload is fixed except for a hex digest."""
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid_digest")
    encoded = base64.b64encode(script.replace("DIGEST", digest).encode("utf-16le")).decode("ascii")
    cmd = (
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -EncodedCommand "
        + encoded
    )
    return wsb(
        "exec", "--id", instance, "--run-as", "ExistingLogin", "--command", cmd, timeout=timeout, check=False
    ).returncode


def recover(journal: Path) -> None:
    """Stop only a previously reserved random ID and confirm it is gone."""
    if journal.exists():
        instance = str(uuid.UUID(json.loads(journal.read_text())["instance"]))
        if instance in sessions():
            wsb("stop", "--id", instance)
            if instance in sessions():
                raise ValueError("sandbox_stop_unverified")
        journal.unlink()


def clipboard(instance: str) -> str:
    """Require the operator's benign sentinel without replacing or saving clipboard contents."""
    marker = "ST-" + instance[:8]
    if not ask(
        "Set your Windows clipboard to this harmless text before continuing: "
        + marker
        + "\nThe isolation check will refuse other content. Continue?"
    ):
        raise ValueError("cancelled")
    if not evidence.call("clipboard", Path(marker)).get("match"):
        raise ValueError("clipboard_sentinel_missing")
    return marker


def trial(path: Path, row: policy.Row, report: policy.Row) -> None:
    """Require a new interactive session, verified mapping and guest digest before launch."""
    instance = str(uuid.uuid4())
    stage = next(p for p in reversed(path.parents) if re.fullmatch("op-[0-9a-f]{32}", p.name))
    journal = stage.parent / "sandbox.json"
    recover(journal)
    if instance in sessions():
        raise ValueError("sandbox_id_collision")
    marker = clipboard(instance)
    share = stage / "trial"
    share.mkdir()
    with path.open("rb") as src, (share / "sample.exe").open("xb") as dst:
        import shutil

        shutil.copyfileobj(src, dst)
    if ntfs.digest(share / "sample.exe") != row["sha256"]:
        raise ValueError("identity_changed")
    started = time.monotonic()
    record: dict[str, Any] = {
        "instance": instance,
        "operation": stage.name,
        "configuration": config(Path("PRIVATE")),
        "status": "starting",
    }
    report["trial"] = record
    ntfs.atomic_json(journal, record)
    try:
        result = wsb("start", "--id", instance, "--config", config(share), "--raw", timeout=90)
        if instance not in result.stdout.decode("utf-8-sig").lower() or instance not in sessions():
            raise ValueError("sandbox_session_unverified")
        wsb("connect", "--id", instance, timeout=60)
        record["probe"] = guest(instance, CHECK, row["sha256"], 60)
        clipboard_matches = evidence.call("clipboard", Path(marker)).get("match")
        if not clipboard_matches or record["probe"] != 37 or instance not in sessions():
            raise ValueError("sandbox_isolation_unverified")
        if not ask(
            "Confirm in the new Sandbox window that protected client is active, devices are disabled, "
            "no clipboard is shared and only the read-only sample folder is mapped. "
            "If you cannot verify all settings, choose No.\nLaunch inside Sandbox?"
        ):
            raise ValueError("sandbox_cancelled")
        if time.monotonic() - started > 300 or instance not in sessions():
            raise ValueError("sandbox_expired")
        record["exit_code"] = guest(instance, RUN, row["sha256"], 300)
        record["status"] = "guest_command_returned"
    except ValueError:
        record["status"] = "refused"
        raise
    except subprocess.TimeoutExpired:
        record["status"] = "timeout"
        raise
    finally:
        record["seconds"] = round(time.monotonic() - started, 2)
        recover(journal)
        record["closed"] = True
