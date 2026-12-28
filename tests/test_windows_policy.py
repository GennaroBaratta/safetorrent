"""Policy tests with synthetic, operation-local evidence."""

import unittest
from copy import deepcopy

from host.windows import policy

DIGEST = "d" * 64
EXE = {
    "path": "Setup.exe",
    "original": "Setup.exe",
    "size": 10,
    "sha256": DIGEST,
    "kind": "exe",
    "host": ["windows_signature_required"],
    "defender": {"status": "no_threat_detected"},
    "signature": {"trust": "valid", "revocation": "checked", "publisher": "CN=Example", "type": "Authenticode"},
}
PIN = {"Setup.exe": {"publisher": "CN=Example"}}


class Policy(unittest.TestCase):
    def decide(self, file=None, *, guest="CLEAN", pins=None, sandbox=True):
        return policy.decide([deepcopy(file or EXE)], guest, PIN if pins is None else pins, sandbox)

    def test_only_manual(self):
        self.assertEqual(self.decide(), ["program", "sandbox"])
        self.assertEqual(self.decide(sandbox=False), ["program"])
        self.assertEqual(self.decide(pins={"Setup.exe": {"sha256": DIGEST}}), ["program", "sandbox"])
        self.assertEqual(self.decide(pins={}), [])
        self.assertEqual(self.decide(pins={"Setup.exe": {"publisher": "other", "sha256": DIGEST}}), [])
        self.assertEqual(self.decide(pins={"Setup.exe": {"publisher": "CN=Example", "sha256": "0" * 64}}), [])

    def test_independent_failures(self):
        for state in ("INFECTED", "UNVOUCHED", "WARNING", "UNSCANNED", "SUSPICIOUS", "-"):
            self.assertFalse(self.decide(guest=state))
        for status in ("detected", "remediated", "unavailable", "incomplete", "timeout", "error", ""):
            self.assertFalse(self.decide({**EXE, "defender": {"status": status}}))
        for key, value in (
            ("trust", "tampered"),
            ("trust", "unsigned"),
            ("revocation", "offline"),
            ("revocation", "revoked"),
            ("revocation", "unknown"),
            ("type", "Catalog"),
        ):
            self.assertFalse(self.decide({**EXE, "signature": {**EXE["signature"], key: value}}))
        for change in (
            {"host": EXE["host"] + ["danger"]},
            {"kind": "unsupported"},
            {"kind": "dll"},
            {"kind": "document"},
        ):
            self.assertFalse(self.decide({**EXE, **change}))

    def test_packages(self):
        dll = {**EXE, "path": "lib.dll", "kind": "dll"}
        self.assertEqual(policy.decide([deepcopy(EXE), dll], "CLEAN", PIN, True), [])
        self.assertIn("origin_missing", dll["reasons"])
        self.assertEqual(
            policy.decide([deepcopy(EXE), dll], "CLEAN", {**PIN, "lib.dll": {"sha256": DIGEST}}, True), ["program"]
        )
        self.assertEqual(self.decide({**EXE, "kind": "msi"}), ["program"])

    def test_document(self):
        doc = {**EXE, "kind": "document", "host": [], "signature": {}}
        self.assertEqual(self.decide(doc), ["documents"])
        self.assertFalse(self.decide({**doc, "defender": {"status": "incomplete"}}))
        self.assertFalse(policy.decide([], "CLEAN", {}, True))

    def test_names_and_selection(self):
        for bad in [
            "../x",
            "con.txt",
            "a.",
            "b ",
            "foo:bar",
            "COM¹.zip",
            "a//b",
            "C:/temp",
            "x\\y",
            "a\u202eb",
            "nul .exe",
            "A~1.txt",
        ]:
            with self.assertRaises(ValueError, msg=bad):
                policy.paths([bad])
        for bad_set in (["a", "A"], ["foo", "foo/x"], ["A/b", "a/c"], ["x", "x"]):
            with self.assertRaises(ValueError):
                policy.paths(bad_set)
        self.assertEqual(policy.mapping(["old/x", "old/y"], "final"), {"old/x": "final/x", "old/y": "final/y"})
        self.assertEqual(policy.mapping(["x", "y"], "final"), {"x": "final/x", "y": "final/y"})
        self.assertEqual(policy.mapping(["x.exe"], "setup.exe"), {"x.exe": "setup.exe"})

    def test_freshness(self):
        for seconds, expected in ((-1, False), (259200, True), (259201, False)):
            self.assertEqual(policy.fresh(seconds), expected)
