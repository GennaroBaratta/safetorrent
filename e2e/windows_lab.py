"""Real loopback torrents for a dedicated WSL lab. Uses the existing restart watcher."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_e2e as lab
import vm_fixtures as seeds

PINS = json.loads(Path(__file__).with_name("windows-fixtures.json").read_text())
QA = lab.ROOT / ".qa"


def require(condition):
    if not condition:
        raise RuntimeError("Lab verification failed")


def configure(run, resume):
    """Use a unique HOME, destination, web service and VM work directory."""
    require(re.fullmatch("[a-f0-9]{32}", run))
    require(os.environ.get("WSL_DISTRO_NAME", "").startswith("SafeTorrentLab"))
    require((lab.REAL_CONF_DIR / "wg0.conf").is_file())
    lab.WORK = f"/srv/quarantine/.st-{run}"
    lab.WEB_UNIT = "st-web-" + run
    lab.PORT = 20000 + int(run[:4], 16) % 20000
    lab.released = QA / ("released-" + run)
    home = Path.home() / ".local/state/safetorrent-tests" / run
    conf = home / ".config/safetorrent"
    if not resume:
        conf.mkdir(mode=0o700, parents=True)
        lab.released.mkdir()
        (conf / "config").write_text(f"USE_VPN=yes\nAI_REVIEW=no\nDISARM_MEDIA=no\nDOWNLOAD_DIR={lab.released}\n")
        (conf / "wg0.conf").symlink_to(lab.REAL_CONF_DIR / "wg0.conf")
    lab.env = dict(os.environ, HOME=str(home), PATH=str(lab.ROOT / "host/wsl") + ":" + os.environ["PATH"])
    require(not lab.item_ids() or resume)
    return conf


def material(case):
    if case == "W02":
        return {"note.txt": b"SafeTorrent Windows lab document.\n"}
    pin = PINS["W04" if case == "package" else case]
    data = (QA / "fixtures" / pin["name"]).read_bytes()
    require(hashlib.sha256(data).hexdigest() == pin["sha256"])
    files = {pin["name"]: data}
    if case == "package":
        files["unverified.dll"] = b"MZ" + bytes(256)
    return files


def make_seed(case, run, conf):
    """Build the torrent inside the VM and independently reconstruct its metadata locally."""
    files = material(case)
    name = "ST-" + run + "-" + case
    blob = b"".join(files[k] for k in sorted(files))
    entries = [{"length": len(files[k]), "path": [k]} for k in sorted(files)]
    parts = b"".join(hashlib.sha1(blob[i : i + seeds.PIECE]).digest() for i in range(0, len(blob), seeds.PIECE))
    info = {"name": name, "piece length": seeds.PIECE, "pieces": parts, "files": entries}
    torrent = seeds.bencode(
        {"info": info, "url-list": [f"http://127.0.0.1:{lab.PORT}/"], "created by": "safetorrent e2e"}
    )
    rid = hashlib.sha1(seeds.bencode(info)).hexdigest()[:10]
    require(rid not in lab.item_ids())
    scratch = conf / case
    scratch.mkdir()
    for filename, data in files.items():
        (scratch / filename).write_bytes(data)
    shutil.copyfile(Path(seeds.__file__), scratch / "vm_fixtures.py")
    target = "/tmp/st-" + run + "-" + case
    lab.sh(["limactl", "copy", "-r", str(scratch), f"{lab.VM}:{target}"], env=lab.env)
    code = (
        "from pathlib import Path; import vm_fixtures as f; "
        "files={p.name:p.read_bytes() for p in Path('.').iterdir() if p.is_file() and p.suffix!='.py'}; "
        f"f.build(Path('{lab.WORK}'),{lab.PORT},{{'{name}':files}})"
    )
    lab.vm(f"cd {target} && python3 -c {lab.sh_quote(code)}")
    digest = lab.vm(f"sha256sum {lab.WORK}/torrents/{name.lower()}.torrent").stdout.split()[0]
    require(digest == hashlib.sha256(torrent).hexdigest())
    torrent_path = conf / (case + ".torrent")
    torrent_path.write_bytes(torrent)
    if case != "W02":
        pin = PINS["W04" if case == "package" else case]
        trust = {rid: {name + "/" + pin["name"]: {k: pin[k] for k in ("publisher", "sha256")}}}
        (conf / "windows-trust.json").write_text(json.dumps(trust))
    options = ["--yes", "--category", "docs" if case == "W02" else "software"]
    if case in PINS:
        options.extend(["--sha256", PINS[case]["sha256"]])
    with lab.fixtures_served_after_restart():
        _, actual = lab.get(str(torrent_path), *options)
    require(actual == rid)
    return {"id": rid, "root": name, "case": case, "at": time.time()}


def result(*args):
    out = lab.st(*args, timeout=2400)
    return next(json.loads(line) for line in out.stdout.splitlines() if line.startswith('{"schema":'))


def verify_trial(rid, report):
    """Use a known fixture twice. The second probe checks that the first guest disk is gone."""
    require("sandbox" in report["allowed"])
    before = lab.item(rid)
    sessions = []
    for _ in range(2):
        test = result("sandbox", rid, "--file-id", report["files"][0]["file_id"])
        trial = test["trial"]
        require(trial["probe"] == 37 and trial["exit_code"] == 0 and trial["closed"])
        require(trial["instance"] not in sessions and report["allowed"] == test["allowed"])
        sessions.append(trial["instance"])
        after = lab.item(rid)
        for key in ("scan", "released_to", "status"):
            require(before.get(key) == after.get(key))
        require(not list(lab.released.iterdir()))
    return {"sessions": sessions, "verdict_unchanged": True, "exported": False}


def check_release(state, slow):
    rid, case = state["id"], state["case"]
    dest = lab.released / state["root"]
    before = lab.item(rid)
    report = result("verify", rid)
    require(not dest.exists() and lab.item(rid)["status"] == "scanned")
    if case == "W10":
        return verify_trial(rid, report)
    if case == "package":
        require(not report["allowed"])
        require(lab.st("release", rid, "--program", "--no-wait", check=False).returncode != 0 and not dest.exists())
        return {"held": True}
    options = [] if slow else ["--no-wait"]
    if case != "W02":
        require(lab.st("release", rid, *options, check=False).returncode != 0 and not dest.exists())
        options.append("--program")
    release = result("release", rid, *options)
    after = lab.item(rid)
    require(after["status"] == "released" and before["scan"]["at"] != after["scan"]["at"])
    for filename, data in material(case).items():
        require((dest / filename).read_bytes() == data)
    require(release["published"])
    return {"export": release, "seconds_since_download": round(time.time() - state["at"]), "rescan": True}


def main(mode, run):
    resume = mode == "ResumeHold"
    conf = configure(run, resume)
    states = conf / "pending.json"
    cases = ["W02", "W03", "W04", "package"] if mode == "E2E" else ["W10" if mode == "Sandbox" else "W03"]
    observations = {}
    for case in cases:
        state = json.loads(states.read_text()) if resume else make_seed(case, run, conf)
        if mode == "StartHold":
            states.write_text(json.dumps(state))
            require(not (lab.released / state["root"]).exists())
            return {"hold": "pending", "run": run}
        if resume:
            require(state["case"] == "W03" and time.time() - state["at"] >= 86400 and lab.item_ids() == {state["id"]})
        observations[case] = check_release(state, resume)
        lab.purge(state["id"])
        require(state["id"] not in lab.item_ids())
    # The work name is a validated random identifier in this dedicated lab.
    lab.vm(f"systemctl stop {lab.WEB_UNIT} 2>/dev/null || true")
    cleanup = f"import shutil; shutil.rmtree({lab.WORK!r})"
    lab.vm(f"python3 -c {lab.sh_quote(cleanup)}")
    shutil.rmtree(conf.parents[1])
    return observations


if __name__ == "__main__":
    try:
        print(json.dumps(main(sys.argv[1], sys.argv[2])))
    except (OSError, ValueError, RuntimeError, AssertionError, subprocess.SubprocessError, StopIteration, KeyError):
        sys.exit("Lab flow incomplete. Inspect the dedicated VM and run folder.")
