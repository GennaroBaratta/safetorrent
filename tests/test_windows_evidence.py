"""Portable event correlation and WSL mount policy regressions."""

import unittest
from unittest import mock

from host.windows import evidence, mounts

PROTECTION = {"active": True, "age": 72, "engine": "1", "definitions": "2", "updated": "now"}
START = {"id": 1000, "record": 10, "scan": "A", "exact": True}
END = {"id": 1001, "record": 11, "scan": "A", "exact": False}


def correlate(*events):
    return evidence.correlate({"events": events, "protection": PROTECTION, "failed": False})["status"]


class Events(unittest.TestCase):
    def test_exact_coverage(self):
        self.assertEqual(correlate(END, START), "no_threat_detected")
        self.assertEqual(correlate(START, {**END, "scan": "B"}), "incomplete")
        self.assertEqual(correlate(START, {**END, "record": 9}), "incomplete")
        self.assertEqual(correlate(END, {**START, "exact": False}), "incomplete")
        self.assertEqual(correlate(START, END, {**START, "scan": "B"}), "incomplete")
        self.assertEqual(correlate(START, END, {**START, "exact": False, "scan": "B"}), "no_threat_detected")
        for code, state in ((1116, "detected"), (1117, "remediated"), (1002, "incomplete")):
            self.assertEqual(correlate(START, END, {**END, "id": code}), state)

    def test_unknown_not_valid(self):
        for code, state in (
            ("800B010C", "revoked"),
            ("80092013", "offline"),
            ("800B010E", "unknown"),
            ("00000001", "unknown"),
        ):
            sig = evidence.interpret(
                {"code": code, "status": "Valid", "matches": True, "codeSigning": True, "type": "Authenticode"}
            )
            self.assertEqual(sig["revocation"], state)
            self.assertNotEqual(sig["trust"], "valid")

    def test_existing_mounts(self):
        section = '[automount]\noptions = "case=off,metadata,uid=1000,umask=077,fmask=077"\n'
        self.assertTrue(mounts.configured(section))
        for bad in (
            section.replace("metadata", ""),
            section.replace("077", "022"),
            section.replace("case=off", "umask=000"),
            "",
        ):
            self.assertFalse(mounts.configured(bad))

    @mock.patch.object(mounts.os, "getuid", create=True, return_value=1000)
    def test_impossible_probe(self, _uid):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(mounts.subprocess, "run") as run:
            for status in (1, 2, 3):
                run.return_value.returncode = status
                with self.assertRaises(ValueError):
                    mounts.denied(Path(tmp), Path(tmp))
            self.assertFalse(list(Path(tmp).iterdir()))
