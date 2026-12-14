"""Generated fixtures only. No chain traffic, client binaries, cloud or real results."""
import copy
import io
import json
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zipfile import ZipFile

import chain
import collect
import evidence
import filter as firewall
import origin
import outage
import producer
import protocol
import recovery
import snapshot
from snapshot import Blocked, digest


def ids(h):
    return [f"bafyfixtureblock{h}a", f"bafyfixtureblock{h}b"]


def root(h):
    return f"bafyfixturestateroot{h}"


def ts(h, parent=None):
    p = h - 1 if parent is None else parent
    keys = protocol.links(ids(h))
    block = dict(Height=h, Timestamp=snapshot.GENESIS_SECONDS + h * 30,
                 Parents=protocol.links(ids(p)), ParentStateRoot={"/": root(p)})
    return dict(Height=h, Cids=keys, Blocks=[block, copy.deepcopy(block)])


def certificate(h):
    return dict(Signature="synthetic", Signers=[1], GPBFTInstance=h,
                ECChain=[dict(Epoch=h, Key=protocol.links(ids(h)))])


class Node:
    """Deterministic synthetic RPC, including an optional null epoch."""
    host = "fixture.invalid"

    def __init__(self, head=400, final=395):
        self.head, self.final = head, final
        self.genesis = chain.GENESIS
        self.null = None
        self.reverse_from = None
        self.bad_root = False

    def tip(self, h):
        if h == self.null:
            h -= 1
        return ts(h, h - 2 if h - 1 == self.null else h - 1)

    def __call__(self, method, *p):
        if method == "ChainGetGenesis":
            return dict(Height=0, Cids=protocol.links([self.genesis]))
        if method == "StateNetworkName":
            return "calibrationnet"
        if method == "StateNetworkVersion":
            return 29
        if method == "NetPeers":
            return ["synthetic-peer"]
        if method == "ChainHead":
            return self.tip(self.head)
        if method == "F3GetLatestCertificate":
            return certificate(self.final)
        if method == "ChainGetTipSet":
            return self.tip(int(p[0][0]["/"].removeprefix("bafyfixtureblock")[:-1]))
        if method == "ChainGetTipSetByHeight":
            result = self.tip(p[0])
            if protocol.links(self.reverse_from or []) == p[1]:
                result["Cids"].reverse()
            return result
        if method == "StateCompute":
            assert p[1] == [] and p[2] == protocol.links(ids(p[0]))
            return {"Root": {"/": root(0 if self.bad_root else p[0])}}
        raise AssertionError(method)


def observations():
    local, ref, rows = Node(), Node(), []
    for i in range(3):
        local.head = ref.head = 400 + i
        local.final, ref.final = 394 + i, 395 + i
        with patch("protocol.epoch", return_value=ref.head), patch("protocol.time.monotonic", return_value=i*30):
            ready = protocol.observe(local, ref, rows, 0)
        if ready != (i == 2):
            raise AssertionError("wrong sample count")
    return rows


def fixture_report(mode="full"):
    samples = observations()
    anchor = samples[-1]["anchor"]
    proof = samples[-1]["proof"]
    rows = [{"client": client, "case": case, "status": "VERIFIED", "import_s": 1,
             "fixed_s": 3000 if case == "mirror" else 2400,
             "live_s": 3100 if case == "mirror" else 3000, "fixed_proof": proof,
             "observations": samples} for client, case in protocol.ORDER]
    exports = [dict(target=t, published_at="2026-01-01T00:00:00+00:00", status="PUBLISHED")
               for t in protocol.targets(100, mode)]
    return dict(mode=mode, restores=rows if mode == "full" else [], exports=exports,
                anchor=anchor, outage_verified=True, drill=True, frozen_s=86400, gap_epochs=2880)


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.local, self.ref = Node(), Node()
        self.now = snapshot.GENESIS_SECONDS + self.ref.head * 30

    def test_original_proof_and_null_parent(self):
        self.ref.null = self.local.null = 394
        anchor = chain.checkpoint(self.ref, 340, now=self.now)
        self.assertEqual(anchor["parent"]["height"], 393)
        proof = chain.confirm(self.local, anchor, self.local("ChainHead"), certificate(395))
        evidence.verify_proof(anchor, proof)
        self.assertEqual(proof["computed_root"], root(393))

    def test_wrong_genesis(self):
        self.ref.genesis = "bafywronggenesis"
        with self.assertRaises(Blocked):
            chain.checkpoint(self.ref, 340, now=self.now)

    def test_checkpoint_must_follow_inputs(self):
        with self.assertRaises(Blocked):
            chain.checkpoint(self.ref, 394, now=self.now)

    def test_canonical_and_certified_order(self):
        anchor = chain.checkpoint(self.ref, 340, now=self.now)
        for start in (400, 395):
            self.local.reverse_from = ids(start)
            with self.assertRaises(Blocked):
                chain.confirm(self.local, anchor, ts(400), certificate(395))

    def test_live_root_check(self):
        self.local.bad_root = True
        anchor = chain.checkpoint(self.ref, 340, now=self.now)
        with self.assertRaises(Blocked):
            chain.confirm(self.local, anchor, ts(400), certificate(395))

    def test_consecutive_progress(self):
        rows = observations()
        self.assertFalse(protocol.progressed(rows[:2]))
        self.assertTrue(protocol.progressed(rows))
        evidence.verify_proof(rows[-1]["anchor"], rows[-1]["proof"])
        for who, key in (("reference", "head"), ("local", "f3"), ("reference", "instance")):
            frozen = copy.deepcopy(rows)
            for row in frozen:
                row[who][key] = frozen[0][who][key]
            self.assertFalse(protocol.progressed(frozen))

    def test_gap_lag_or_error_breaks_streak(self):
        for field, value in (("elapsed_s", 45), ("lag", -6), ("lag", 6), ("anchor", None)):
            rows = observations()
            rows[1][field] = value
            self.assertFalse(protocol.progressed(rows))

    def test_stale_reference(self):
        with patch("protocol.epoch", return_value=406), self.assertRaises(Blocked):
            protocol.ref_view(self.ref)

    def test_recent_chain_disagreement(self):
        self.local.reverse_from = ids(395)
        with self.assertRaises(Blocked):
            protocol.shared_anchor(self.local, self.ref, protocol.view(self.local), protocol.view(self.ref))

    def test_f3_ahead_of_local_head_cannot_win(self):
        self.local.head = 399
        self.local.final = self.ref.final = 400
        with patch("protocol.epoch", return_value=400):
            self.assertFalse(protocol.observe(self.local, self.ref, [], 0))

    def test_null_export_and_no_backfill(self):
        self.ref.null = self.local.null = 390
        def select(target, cutoff):
            return protocol.check_export_tip(self.local, self.ref, protocol.view(self.local),
                                             protocol.view(self.ref), target, cutoff)
        with patch("protocol.epoch", return_value=400):
            self.assertEqual(select(390, 150)["height"], 389)
            for target, cutoff in ((390, 389), (369, 100), (396, 100)):
                with self.assertRaises(Blocked):
                    select(target, cutoff)

    def test_full_schedule_and_separate_thresholds(self):
        report = fixture_report()
        self.assertEqual([x["target"] for x in report["exports"]], list(range(340, 2981, 240)))
        result = protocol.conclusions(report)
        self.assertEqual(result["day_comparison"], "MET")
        self.assertEqual(result["live_threshold"], "BELOW_THRESHOLD")
        for key, value in (("frozen_s", 86399), ("gap_epochs", 2879), ("outage_verified", False)):
            adjusted = dict(report, **{key: value})
            self.assertEqual(protocol.conclusions(adjusted)["day_comparison"], "INCONCLUSIVE")
        report["restores"][0]["status"] = "INCONCLUSIVE"
        self.assertEqual(protocol.conclusions(report)["day_comparison"], "INCONCLUSIVE")

    def test_continuity_is_separate_and_requires_three_successive_files(self):
        report = fixture_report("continuity")
        result = protocol.conclusions(report)
        self.assertEqual(result["day_comparison"], "OUT_OF_SCOPE")
        self.assertNotIn("live_comparison", result)
        report["exports"][1].pop("published_at")
        self.assertEqual(protocol.conclusions(report)["independent_production"], "INCONCLUSIVE")


class PublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.base = Path(temp.name)
        self.addCleanup(temp.cleanup)
        self.addCleanup(self.writable)
        (self.base / "private").mkdir()
        self.origin = origin.Origin(self.base)
        self.seed = self.base / "fixture"
        self.seed.write_bytes(b"synthetic bytes for offline tests")
        self.info = dict(sha256=digest(self.seed), size=self.seed.stat().st_size, height=20)
        self.record = self.origin.publish(self.seed, self.info)

    def writable(self):
        for path in self.base.rglob("*"):
            if path.is_dir():
                path.chmod(0o700)

    def test_http_transfer_and_signed_record(self):
        with self.origin.serving() as url:
            t = self.origin.retrieve(url, self.record, self.base / "received")
            self.assertGreaterEqual(t["retrieval_s"], 0)
            self.assertGreaterEqual(t["sha256_s"], 0)
            with self.assertRaises(Blocked):
                self.origin.retrieve(url, dict(self.record, height=99), self.base / "false")

    def test_quarantine_and_replay(self):
        check = self.origin.drill(self.seed, self.info, self.base / "private" / "bad")
        self.assertNotEqual(check["original"], check["quarantined"])
        self.assertEqual(check["before"], check["after"])
        with self.assertRaises(Blocked):
            self.origin.publish(self.seed, self.info)

    def test_bad_key_and_altered_manifest(self):
        obj = self.origin.base / self.info["sha256"]
        altered = self.base / "altered"
        altered.write_bytes(b"{}")
        for key, path in ((self.origin.pin, altered), ("a"*64, obj / "manifest.json")):
            with self.assertRaises(Blocked):
                origin.verify_signature(self.origin.public, key, path, obj / "manifest.sig")

    def test_partial_bundle_privacy_transfer_and_hash(self):
        log = self.base / "events.jsonl"
        log.write_text('{"event":"synthetic"}\n')
        (self.base / "private" / "wallet").write_text("SYNTHETIC_SECRET")
        report = dict(status="RUNNING", mode="continuity", public_key_sha256=self.origin.pin,
                      source_sha256=evidence.source_hashes(), exports=[], restores=[], failures=[],
                      mirror=self.record)
        sha = evidence.write_archive(self.base, report)
        path = self.base / "phase2-evidence.zip"
        with ZipFile(path) as archive:
            for name in archive.namelist():
                self.assertNotIn("private/", name)
                self.assertNotIn(".car.zst", name)
                self.assertNotIn(self.origin.secret.read_bytes(), archive.read(name))
                self.assertNotIn(b"-----BEGIN " + b"PRIVATE KEY-----", archive.read(name))
        self.assertEqual(evidence.verify_archive(path, sha, self.origin.pin, partial=True), "RUNNING")
        with self.assertRaises(Blocked):
            evidence.verify_archive(path, sha, self.origin.pin)
        with self.assertRaises(Blocked):
            evidence.verify_archive(path, "0"*64, self.origin.pin, partial=True)
        packet = io.BytesIO()
        collect.send(self.base, packet)
        transfers = self.base / "transfers"
        with patch("builtins.print"):
            for _ in range(2):
                self.assertEqual(collect.receive(packet.getvalue(), transfers), "RUNNING")
        self.assertEqual(len(list(transfers.glob("capture-*.zip"))), 1)
        with self.assertRaises(Blocked):
            collect.receive(packet.getvalue()[:-1], transfers)
        with self.assertRaises(Blocked):
            collect.receive(packet.getvalue().replace(self.origin.pin.encode(), b"a"*64, 1), transfers)


class HostTests(unittest.TestCase):
    def test_reference_retries_connection_errors_only(self):
        log = Mock()
        rpc = protocol.Reference(log)
        error = chain.Unavailable("F3GetLatestCertificate RPC error 1")
        cert = certificate(410)
        with patch.object(chain.Rpc, "__call__", side_effect=[error, cert]), patch("protocol.time.sleep"):
            self.assertEqual(rpc("F3GetLatestCertificate"), cert)
            log.assert_called_once()
        for exc, count in ((error, 8), (chain.Unavailable("timeout"), 1)):
            with patch.object(chain.Rpc, "__call__", side_effect=exc) as method, patch("protocol.time.sleep"):
                with self.assertRaises(chain.Unavailable):
                    rpc("F3GetLatestCertificate")
                self.assertEqual(method.call_count, count)

    def test_metadata_rejects_v1_empty_f3_and_reordered_cids(self):
        text = ("Snapshot version: 2\nHead Tipset: a\n   b\nF3 data: b" + "a"*50 +
                "\nF3 snapshot version: 1\nF3 snapshot first instance: 3\nF3 snapshot last instance: 4\n")
        self.assertEqual(origin.metadata(text, ["a", "b"])["last_instance"], 4)
        for bad in (text.replace("version: 2", "version: 1"), text.split("F3 data")[0],
                    text.replace("a\n   b", "b\n   a"), text.replace("instance: 4", "instance: 1")):
            with self.assertRaises(Blocked):
                origin.metadata(bad, ["a", "b"])

    def test_uid_scope_address_collision_and_quota(self):
        rules = firewall.rules(111, ["1.1.1.1"], ["8.8.8.8"])
        self.assertIn("skuid 111 jump locked", rules)
        self.assertIn("udp dport { 80, 443 }", rules)
        self.assertIn("24576 mbytes", firewall.install(111, "full"))
        with self.assertRaises(ValueError):
            firewall.rules(111, ["1.1.1.1"], ["1.1.1.1"])

    def test_outage_rejects_false_failures(self):
        guard = outage.Outage(Mock())
        guard.paths = {"https://example.invalid/": ["1.1.1.1"]}
        guard.rules = 'counter packets 0 bytes 0 reject comment "primary"'
        with patch("outage.addresses", return_value=["1.1.1.1"]), \
             patch("outage.firewall", return_value=guard.rules), patch("outage.probe") as probe:
            with self.assertRaises(outage.OutageFailure):
                guard.verify()
            probe.side_effect = TimeoutError()
            with self.assertRaises(outage.OutageFailure):
                guard.verify()
            probe.side_effect = ConnectionRefusedError(111, "test refusal")
            with self.assertRaises(outage.OutageFailure):
                guard.verify()


class SyntheticClock:
    """Advance the two generated chains only in response to sleeps in the runner."""
    def __init__(self, *nodes):
        self.nodes = nodes
        self.seconds = 0

    def time(self):
        return snapshot.GENESIS_SECONDS + 400 * 30 + self.seconds

    def monotonic(self):
        return self.seconds

    def sleep(self, delay):
        self.seconds += delay
        for node in self.nodes:
            node.head = 400 + int(self.seconds // 30)
            node.final = node.head - 5


class SyntheticWorkflow(unittest.TestCase):
    def test_transient_stale_observation_cannot_consume_future_slots(self):
        local, ref = Node(), Node()
        clock = SyntheticClock(local, ref)
        run = SimpleNamespace(ref=ref, tick=Mock(), deadline=9000, log=Mock())
        local_session = (None, local, None, 0, run.deadline, 8000)
        actual_view = protocol.ref_view
        def read_ref(node):
            if protocol.epoch() < 643:
                raise Blocked("generated stale reference")
            return actual_view(node)
        with (patch("producer.time", clock), patch("protocol.time", clock),
              patch("clients.check_time"), patch("producer.ref_view", read_ref)):
            observation, reference = producer.await_slot(run, local_session, 640)
            self.assertEqual(observation["f3"], 640)
            self.assertEqual(reference["f3"], 640)
            self.assertEqual(protocol.epoch(), 645)
            self.assertTrue(any(c.args[0] == "health_inconclusive" for c in run.log.call_args_list))
            with self.assertRaisesRegex(Blocked, "Target missed"):
                producer.await_slot(run, local_session, 610)

    def test_twenty_four_hour_control_flow_with_generated_inputs(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        self.addCleanup(self.unlock, folder)
        (folder / "private").mkdir()
        (folder / "export.jwt").write_text("synthetic")
        seed = folder / "synthetic-seed"
        seed.write_bytes(b"generated seed")
        info = dict(height=360, size=seed.stat().st_size, sha256=digest(seed), case="seed",
                    url="https://fixture.invalid/seed")
        local, ref = Node(), Node()
        clock = SyntheticClock(local, ref)
        events = folder / "events.jsonl"
        def log(event, **fields):
            with events.open("a") as out:
                out.write(json.dumps(dict(event=event, **fields)) + "\n")
        barrier = Mock()
        barrier.discover.side_effect = lambda url: log("probe_before", url=url)
        barrier.block.side_effect = lambda: log("block")
        def verify():
            log("probe_after", url=info["url"])
            log("rules_checked", probes=1, rejects=1)
        barrier.verify.side_effect = verify
        report = dict(mode="full", status="RUNNING", source_sha256=evidence.source_hashes(),
                      exports=[], restores=[], transfers={}, failures=[])
        # Input metadata only. A generated pin is substituted in the verifier below.
        report["binaries"] = {name: dict(version="0.40.0-fixture", sha256="a"*64)
                              for name in ("forest-cli", "forest-tool", "lotus", "forest")}
        cache = dict(parameters={"generated": "test"}, actor_bundle="test")
        run = SimpleNamespace(root=folder, ref=ref, report=report, outage=barrier, deadline=120000,
                              tick=Mock(), log=log, save=Mock(), cache=Mock(return_value=cache),
                              check_cache=Mock(), failure=Mock(side_effect=AssertionError("failure")))
        active = []
        @contextmanager
        def launch(run, client, source, row, producer=False):
            self.assertFalse(active)
            active.append(client)
            row.update(import_s=5, rpc_retries=0)
            start = clock.monotonic()
            clock.sleep(5)
            yield folder, local, None, start, run.deadline, 8000
            active.pop()

        def generate(run, name, args, **options):
            path = Path(args[-1])
            if name == "forest-cli":
                self.assertEqual(args[:2], ["snapshot", "export"])
                self.assertIn("v2", args)
                height = int(args[args.index("--tipset") + 1])
                path.write_bytes(f"generated {height}".encode())
                Path(str(path) + ".sha256sum").write_text(digest(path))
                return "Export completed."
            if args[:2] == ["archive", "metadata"]:
                height = int(path.read_text().split()[1])
                return ("Snapshot version: 2\nHead Tipset: " + " ".join(ids(height)) +
                        "\nF3 data: b" + "a"*50 + "\nF3 snapshot version: 1\n"
                        f"F3 snapshot first instance: 1\nF3 snapshot last instance: {local.final}\n")
            self.assertIn("--check-stateroots", args)
            return "Snapshot is valid"

        with (patch("producer.prepare"), patch("producer.download_latest", return_value=(seed, info)),
              patch("snapshot.live_pair", return_value={"fresh": info}),
              patch("producer.command", side_effect=generate), patch("producer.launch", launch),
              patch("recovery.launch", launch), patch("clients.check_time"),
              patch("producer.shutil.disk_usage", return_value=SimpleNamespace(free=500*snapshot.GIB)),
              patch("producer.time", clock), patch("chain.time", clock),
              patch("recovery.time", clock), patch("protocol.time", clock)):
            server, records = producer.produce(run)
            recovery.recover(run, server, records)
        self.assertEqual(len(report["exports"]), 12)
        self.assertEqual(len(report["restores"]), 4)
        self.assertTrue(all(r["live_s"] > r["fixed_s"] for r in report["restores"]))
        self.assertEqual(report["gap_epochs"], 2922)
        report["status"] = "COMPLETE"
        checksum = evidence.write_archive(folder, report)
        bundle = folder / "phase2-evidence.zip"
        packet = io.BytesIO()
        collect.send(folder, packet)
        with patch("evidence.client_pins", return_value=report["binaries"]), patch("builtins.print"):
            self.assertEqual(evidence.verify_archive(bundle, checksum, server.pin), "COMPLETE")
            laptop = folder / "synthetic-retrieval"
            self.assertEqual(collect.receive(packet.getvalue(), laptop), "COMPLETE")
            self.assertEqual(digest(laptop / "phase2-evidence.zip"), checksum)
            report["restores"][0]["fixed_proof"]["computed_root"] = root(0)
            with self.assertRaises(Blocked):
                evidence.verify_records(report, [json.loads(s) for s in events.read_text().splitlines()])

    @staticmethod
    def unlock(folder):
        for path in folder.rglob("*"):
            if path.is_dir():
                path.chmod(0o700)


if __name__ == "__main__":
    unittest.main()
