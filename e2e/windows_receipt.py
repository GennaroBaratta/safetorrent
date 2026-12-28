"""Exercise the real confined receiver on harmless local tar streams, without starting Lima."""

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads(Path(__file__).with_name("windows-fixtures.json").read_text())


def confined(stage, command, data=b""):
    """Match the CLI's namespaces. Rebind the temporary test parent under masked /tmp."""
    argv = [
        "bwrap",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--ro-bind",
        str(stage.parent),
        str(stage.parent),
        "--bind",
        str(stage),
        str(stage),
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "SAFETORRENT_HOST_OS",
        "wsl",
        "/usr/bin/python3",
        "-I",
        *command,
    ]
    return subprocess.run(argv, input=data, capture_output=True, check=True, timeout=90).stdout


def test_file(name, data, expected):
    with tempfile.TemporaryDirectory() as work:
        stage = Path(work) / "stage"
        stage.mkdir()
        manifest = stage.parent / "manifest"
        digest = hashlib.sha256(data).hexdigest()
        manifest.write_text(json.dumps({name: [len(data), digest]}))
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        args = [str(stage), str(manifest)]
        confined(stage, ["-c", "import os; assert not os.listdir('/run') and 'WSL_INTEROP' not in os.environ"])
        confined(stage, [str(ROOT / "host/receive.py"), *args], buf.getvalue())
        subprocess.run(["/usr/bin/python3", "-I", str(ROOT / "host/verify_manifest.py"), *args], check=True)
        inventory = json.loads(confined(stage, [str(ROOT / "host/windows/inventory.py"), *args, name]))
        assert len(inventory) == 1 and inventory[0]["kind"] == expected and inventory[0]["sha256"] == digest
        assert inventory[0]["host"] == ([] if expected == "document" else ["windows_signature_required"])
        return inventory[0]


if __name__ == "__main__":
    if not sys.platform.startswith("linux"):
        sys.exit("Run this receipt test in WSL.")
    rows = [test_file("document.txt", b"SafeTorrent lab document\n", "document")]
    for item in PINS.values():
        path = ROOT / ".qa" / "fixtures" / item["name"]
        data = path.read_bytes()
        assert hashlib.sha256(data).hexdigest() == item["sha256"]
        rows.append(test_file(path.name, data, path.suffix[1:]))
    print(json.dumps(rows))
