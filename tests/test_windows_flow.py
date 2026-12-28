"""Simulated native flows. No download is started, released or executed."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

from host.windows import bridge, sandbox

ROOT = Path(__file__).resolve().parents[1]


class Sandbox(unittest.TestCase):
    def test_isolation(self):
        path = Path("A&B <folder>")
        xml = ET.fromstring(sandbox.config(path))
        self.assertEqual(len(xml.findall("MappedFolders/MappedFolder")), 1)
        self.assertEqual(xml.findtext(".//HostFolder"), str(path))
        self.assertEqual(xml.findtext(".//ReadOnly"), "true")
        self.assertIsNone(xml.find("LogonCommand"))
        for key in sandbox.DISABLED:
            self.assertEqual(xml.findtext(key), "Disable")

    def test_guest_context(self):
        with mock.patch.object(sandbox, "wsb") as wsb:
            sandbox.guest("id", sandbox.CHECK, "d" * 64, 60)
            args = wsb.call_args.args
            self.assertEqual(args[:5], ("exec", "--id", "id", "--run-as", "ExistingLogin"))
            with self.assertRaises(ValueError):
                sandbox.guest("id", sandbox.RUN, "bad", 60)

    def test_only_owned_session_stopped(self):
        with tempfile.TemporaryDirectory() as d:
            journal = Path(d) / "session"
            instance = "12345678-1234-1234-1234-123456789012"
            journal.write_text(json.dumps({"instance": instance}))
            with (
                mock.patch.object(sandbox, "sessions", side_effect=[{instance, "foreign"}, {"foreign"}]),
                mock.patch.object(sandbox, "wsb") as wsb,
            ):
                sandbox.recover(journal)
                sandbox.recover(journal)
            wsb.assert_called_once_with("stop", "--id", instance)

    def test_trial_never_publishes(self):
        with (
            mock.patch.object(bridge, "collect"),
            mock.patch.object(bridge, "confirm", return_value=True) as consent,
            mock.patch.object(bridge, "exchange"),
            mock.patch.object(bridge, "ntfs") as ntfs,
            mock.patch.object(bridge, "sandbox") as wsb,
            mock.patch.object(bridge, "policy") as policy,
            mock.patch.object(bridge, "evidence"),
        ):
            policy.decide.return_value = ["sandbox"]
            request = {"source": "source", "guest": "CLEAN", "pins": {}, "file_id": "known"}
            report = {
                "action": "sandbox",
                "operation": "a",
                "files": [{"file_id": "known", "path": "app.exe", "defender": {}}],
            }
            bridge.perform(request, report, Path("."))
            wsb.trial.assert_called_once()
            consent.return_value = False
            with self.assertRaisesRegex(ValueError, "cancelled"):
                bridge.perform(request, report, Path("."))
            self.assertEqual(consent.call_count, 2)
            self.assertEqual(request["guest"], "CLEAN")
            self.assertNotIn("published", report)
            ntfs.publish.assert_not_called()
            with self.assertRaisesRegex(ValueError, "unknown_file_id"):
                bridge.perform({**request, "file_id": "another"}, report, Path("."))

    def test_launch_timeout_does_not_run_locally(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / ("op-" + "0" * 32) / "sample.exe"
            path.parent.mkdir()
            path.write_bytes(b"test")
            with (
                mock.patch.object(sandbox, "ask", return_value=True),
                mock.patch.object(sandbox, "sessions", return_value=set()),
                mock.patch.object(sandbox.evidence, "call", return_value={"match": True}),
                mock.patch.object(sandbox, "wsb", side_effect=subprocess.TimeoutExpired("wsb", 30)) as cli,
                mock.patch.object(sandbox, "guest") as guest,
            ):
                report = {}
                with self.assertRaises(subprocess.TimeoutExpired):
                    sandbox.trial(path, {"sha256": sandbox.ntfs.digest(path)}, report)
                self.assertEqual(cli.call_args.args[0], "start")
                guest.assert_not_called()
                self.assertEqual(report["trial"]["status"], "timeout")


@unittest.skipIf(os.name == "nt", "The Linux verifier uses O_NOFOLLOW")
class Inventory(unittest.TestCase):
    def test_content_and_name(self):
        import hashlib
        import io
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            archive.writestr("payload.exe", b"MZ")
        for original, name, data, kind in (
            ("a.txt", "book.txt", b"chapter", "document"),
            ("stub.exe", "setup.exe", b"MZ", "unsupported"),
            ("notes.txt", "notes.txt", b"MZprogram", "unsupported"),
            ("notes.exe", "notes.txt", b"text", "unsupported"),
            ("notes.zip", "report.docx", buf.getvalue(), "unsupported"),
            ("report.docx", "report.docx", buf.getvalue(), "unsupported"),
            ("app.7z", "notes.txt", b"7z\xbc\xaf\x27\x1c", "unsupported"),
        ):
            with self.subTest(original=original, name=name), tempfile.TemporaryDirectory() as d:
                stage = Path(d) / "files"
                stage.mkdir()
                (stage / original).write_bytes(data)
                manifest = stage.parent / "manifest"
                manifest.write_text(json.dumps({original: [len(data), hashlib.sha256(data).hexdigest()]}))
                res = subprocess.run(
                    [sys.executable, "-I", str(ROOT / "host/windows/inventory.py"), str(stage), str(manifest), name],
                    env={**os.environ, "SAFETORRENT_HOST_OS": "wsl"},
                    text=True,
                    capture_output=True,
                    check=True,
                )
                self.assertEqual(json.loads(res.stdout)[0]["kind"], kind)


@unittest.skipIf(os.name == "nt", "The GUI server runs in WSL or macOS")
class WindowsAPI(unittest.TestCase):
    def test_no_browser_paths_or_forcing(self):
        sys.path.insert(0, str(ROOT / "gui"))
        from appserver import api

        with mock.patch.object(api.basics, "WSL", True), mock.patch.object(api.vmlink, "cli") as cli:
            for action, body in (
                ("release", {"force": True}),
                ("verify", {"path": "C:"}),
                ("sandbox", {"file_id": "a" * 64, "command": "run"}),
                ("sandbox", {"file_id": "../x"}),
            ):
                with self.assertRaises(api.basics.ApiError):
                    api.item_action("abcdef", action, body)
            cli.assert_not_called()
            cli.return_value = '{"schema":1,"download":"abcdef","files":[]}'
            api.item_action("abcdef", "sandbox", {"file_id": "0" * 64})
            self.assertEqual(cli.call_args.args, ("sandbox", "abcdef", "--file-id", "0" * 64))
