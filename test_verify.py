"""Tests for the public review command. Only temporary copies are modified."""
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import verify
from snapshot import Blocked, digest


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name) / "calibration"
        shutil.copytree(verify.DATA, self.data, copy_function=shutil.copyfile)
        self.results = self.data / "results.json"
        self.run = json.loads(self.results.read_bytes())
        self.first = self.data / "manifests" / self.run["exports"][0]["sha256"]

    def test_good_packet(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            verify.verify(self.data)
        self.assertIn("13 signed manifests", out.getvalue())

    def test_signature_change(self):
        sig = self.first / "manifest.sig"
        raw = sig.read_bytes()
        sig.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        with self.assertRaisesRegex(Blocked, "signature"):
            verify.verify(self.data)

    def test_signed_content_change(self):
        manifest = self.first / "manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b" ")
        with self.assertRaisesRegex(Blocked, "signature"):
            verify.verify(self.data)

    def test_replaced_key(self):
        (self.data / "publisher.pem").write_bytes(b"wrong key")
        with self.assertRaisesRegex(Blocked, "Publisher key"):
            verify.verify(self.data)

    def test_changed_clock(self):
        self.run["restores"][0]["live_s"] -= 1
        self.results.write_text(json.dumps(self.run))
        with self.assertRaisesRegex(Blocked, "differs"):
            verify.verify(self.data)

    def test_unbound_height(self):
        self.run["exports"][0]["height"] += 1
        with self.assertRaisesRegex(Blocked, "disagrees"):
            verify.attach_manifests(self.data, self.run)

    def test_inconsistent_state_even_if_results_rehashed(self):
        for field, message in (("root", "Broken local proof"), ("order", "Wrong finalized block order")):
            with self.subTest(field=field):
                run = json.loads((verify.DATA / "results.json").read_bytes())
                restore = run["restores"][1]
                if field == "root":
                    restore["fixed_proof"]["computed_root"] = "invalid"
                else:
                    restore["observations"][0]["anchor"]["child"]["cids"][0] = "invalid"
                self.results.write_text(json.dumps(run))
                with patch.dict(verify.PINS, {"results.json": digest(self.results)}):
                    with self.assertRaisesRegex(Blocked, message):
                        verify.verify(self.data)

    def test_missing_probe(self):
        events = [json.loads(row) for row in (self.data / "probes.jsonl").read_bytes().splitlines()]
        del events[6]
        with self.assertRaisesRegex(Blocked, "probe round"):
            verify.check_events(events)
