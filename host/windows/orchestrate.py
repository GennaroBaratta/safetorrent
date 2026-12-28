"""WSL side of the native pipe, outside Bubblewrap and under the existing VM lock."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from host import verify_manifest
from host.windows import mounts

CONF = Path.home() / ".config/safetorrent"


def translate(path: Path, mode: str = "-w") -> str:
    """Translate a trusted local path as data, outside any shell."""
    return subprocess.check_output(["wslpath", mode, str(path)], text=True, timeout=10).strip()


def guest(*args: str) -> str:
    """Recheck current VM state with the same fixed command as the CLI."""
    return subprocess.check_output(
        [
            "limactl",
            "shell",
            "--workdir",
            "/",
            "safetorrent",
            "--",
            "sh",
            "-c",
            os.environ["ST_GUEST"],
            "st-guest",
            *args,
        ],
        stdin=subprocess.DEVNULL,
        timeout=120,
        text=True,
    ).rstrip("\n")


def pins(rid: str) -> dict[str, Any]:
    """Only a host-maintained policy may supply the expected signer or official digest."""
    path = CONF / "windows-trust.json"
    if not path.exists():
        return {}
    data = json.loads(path.read_text(), object_pairs_hook=verify_manifest.unique)
    result = data.get(rid, {})
    if not isinstance(result, dict):
        raise ValueError("invalid_origin_policy")
    return result


def handshake(msg: dict[str, Any], request: dict[str, Any]) -> None:
    """Check Windows staging as the VM user and revalidate the scan before commit."""
    rid = request["download"]
    if "probe" in msg:
        mounts.verify([Path(translate(Path(msg["probe"]), "-u"))])
    elif "recheck" in msg:
        if (
            guest("release-info", rid) != os.environ["ST_INFO"]
            or guest("manifest", rid) != Path(sys.argv[2], "manifest").read_text().rstrip("\n")
            or pins(rid) != request["pins"]
        ):
            raise ValueError("scan_or_policy_changed")
    elif msg.get("published") == request["files"][0]["path"].split("/")[0] and request["action"] in {
        "documents",
        "program",
    }:
        guest("mark-released", rid, str(Path(sys.argv[3]) / msg["published"]))
    else:
        raise ValueError("invalid_handshake")


def run(request: dict[str, Any]) -> int:
    """Exchange JSON over child pipes only. Never dispatch commands from response strings."""
    native = shutil.which("python.exe")
    if not native:
        sys.exit("error: Install Windows Python 3.11+ and make python.exe available in WSL.")
    script = translate(Path(__file__).with_name("bridge.py").resolve())
    if script.startswith("\\\\"):
        sys.exit("error: Install SafeTorrent on a trusted NTFS volume. Windows may block scripts from WSL shares.")
    with subprocess.Popen(
        [native, "-I", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8"
    ) as child:
        if child.stdin is None or child.stdout is None:
            raise OSError("pipe unavailable")
        child.stdin.write(json.dumps(request) + "\n")
        child.stdin.flush()
        for line in child.stdout:
            msg = json.loads(line)
            if msg.get("schema") == 1:
                print(json.dumps(msg))
                return child.wait(timeout=10)
            handshake(msg, request)
            child.stdin.write("ok\n")
            child.stdin.flush()
    raise ValueError("native_verifier_failed")


def main() -> int:
    """Build requests only from trusted CLI state and the local inventory."""
    action = sys.argv[1]
    if action == "check":
        return run({"action": "check"})
    work = Path(sys.argv[2])
    rid = sys.argv[4]
    return run(
        {
            "action": action,
            "files": json.loads((work / "inventory").read_text()),
            "download": rid,
            "destination": translate(Path(sys.argv[3])),
            "source": translate(work / "files"),
            "guest": sys.argv[5],
            "pins": pins(rid),
            "file_id": sys.argv[6],
        }
    )


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(
            "error: Windows verification stopped. Check mount access, VM state and trust policy ("
            + type(error).__name__
            + ")."
        )
