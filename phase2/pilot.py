"""Private Calibration pilot. Only the run subcommand starts a node, on dedicated Linux."""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

import chain
import clients
import snapshot
from evidence import SOURCE, client_pins, source_hashes, verify_archive, write_archive
from outage import Outage, OutageFailure, firewall
from producer import produce
from protocol import Reference, check_version, conclusions, ref_view, utc
from recovery import recover
from snapshot import Blocked, GIB, check, digest


def baseline():
    records = json.loads((SOURCE / "baseline.json").read_bytes())
    for name in ("clients.py", "chain.py", "snapshot.py"):
        check(digest(SOURCE / name) == records["executed"][name], "Changed baseline module")


def probe(reference=None):
    baseline()
    reference = reference or Reference(lambda event, **data: print(event, data, file=sys.stderr))
    fresh = snapshot.live_pair()["fresh"]
    head = reference("ChainHead")
    check_version(reference, head)
    ref = ref_view(reference)
    anchor = chain.checkpoint(reference, fresh["height"])
    return dict(at=utc(), reference=reference.host, head=ref["head"], f3=ref["f3"],
                network_version=reference("StateNetworkVersion", head["Cids"]),
                primary=fresh, parent=anchor["parent"]["height"], child=anchor["child"]["height"])


def binaries():
    versions = clients.tools()
    for name, pin in client_pins().items():
        check(all(versions[name][k] == v for k, v in pin.items()), "Wrong binary " + name)
    for name in ("forest-cli", "forest-tool"):
        exe = Path(shutil.which(name)).resolve()
        version = subprocess.check_output([exe, "--version"], text=True, timeout=30).strip()
        check("0.40.0" in version, "Unexpected Forest utility version")
        versions[name] = dict(exe=str(exe), sha256=digest(exe), version=version)
    return versions


def resources(root):
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, rest = line.split(":")
        if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            mem[key] = int(rest.split()[0])
    tx = rx = 0
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        dev, data = line.split(":")
        if dev.strip() != "lo":
            rx += int(data.split()[0])
            tx += int(data.split()[8])
    return dict(cores=os.cpu_count(), load=os.getloadavg(), memory_kib=mem, tx=tx, rx=rx,
                free_bytes=shutil.disk_usage(root).free)


class Pilot:
    def __init__(self, root, mode, expires):
        import pwd
        check(platform.system() == "Linux" and platform.machine() == "x86_64"
              and pwd.getpwuid(os.getuid()).pw_name == "filpilot", "Dedicated pilot user required")
        remaining = expires - time.time()
        limit = 34 if mode == "full" else 10
        check(900 < remaining <= limit * 3600, "Wrong hard-stop window")
        self.deadline = time.monotonic() + remaining - 600
        self.root = root.resolve()
        self.root.mkdir(mode=0o700)
        (self.root / "private").mkdir(mode=0o700)
        self.ref = Reference(self.log)
        self.outage = Outage(self.log)
        self.report = dict(started=utc(), mode=mode, reference=self.ref.host, expires=expires,
                           status="RUNNING", exports=[], restores=[], transfers={}, failures=[],
                           interventions=[{"stage": "Linux preflight", "issue": "5 fixture publication "
                                           "errors before live startup", "fix": "Lock the object directory "
                                           "after rename and before replacing the latest pointer"},
                                          {"stage": "Aborted first outage", "cutoff": 4327048,
                                           "previous_archive": "f5b48e194a34f3379557b77a88e9d624671abb69d89854146b4b201554fe1810",
                                           "issue": "Filfox fell behind. A pre-target reading consumed "
                                           "all slots in error before any export. These were not 12 elapsed windows.",
                                           "fix": "Fresh run, original expiry, separate homes. Log early "
                                           "health failures and wait for each target. Pin GLIF with bounded "
                                           "retries of F3 RPC error 1 within an observation."}],
                           source_sha256=source_hashes(), outage_verified=False)
        self.last_save = 0
        self.last_check = 0

    def log(self, event, **data):
        with (self.root / "events.jsonl").open("a", encoding="utf8") as stream:
            stream.write(json.dumps(dict(at=utc(), event=event, **data)) + "\n")

    def failure(self, exc, stage):
        detail = {"stage": stage, "error": type(exc).__name__, "time": utc()}
        if isinstance(exc, (Blocked, chain.Unavailable)):
            # These messages are generated by our checks. Exclude arbitrary network text.
            detail["reason"] = str(exc).split("Archive transfer interrupted")[0][:150]
        self.log("failure", **detail)
        self.report["failures"].append(detail)
        return detail

    def cache(self):
        proofs = {f.name: digest(f) for f in (self.root / "proofs").iterdir()
                  if f.is_file() and f.stat().st_size and not f.name.endswith(".lock")}
        check(proofs, "Empty parameter cache")
        return {"parameters": proofs, "actor_bundle": digest(self.root / "actors.car.zst")}

    def check_cache(self):
        check(self.report["cache"] == self.cache(), "Warm cache changed across clients")

    def save(self):
        self.log("resources", **resources(self.root))
        self.last_save = time.monotonic()
        checksum = write_archive(self.root, self.report)
        print(utc(), self.report["status"], "archive", checksum,
              "publisher", self.report.get("public_key_sha256", "pending"), flush=True)

    def tick(self):
        now = time.monotonic()
        check(now < self.deadline, "Evidence collection deadline reached")
        if self.outage.rules and now - self.last_check >= 300:
            self.outage.verify()
            self.last_check = time.monotonic()
        if now - self.last_save >= 120:
            self.save()

    def execute(self):
        report = self.report
        try:
            initial = report["host"] = resources(self.root)
            reserve = 225 if report["mode"] == "full" else 112
            check(initial["free_bytes"] >= reserve * GIB and initial["cores"] >= 4 and
                  initial["memory_kib"]["MemTotal"] >= 30 * (1 << 20), "Insufficient host capacity")
            self.log("before", rules=firewall("status"))
            baseline()
            self.save()
            self.binaries = binaries()
            report["binaries"] = {name: {k: v for k, v in pin.items() if k != "exe"}
                                  for name, pin in self.binaries.items()}
            report["preflight"] = probe(self.ref)
            self.save()
            origin, records = produce(self)
            if report["mode"] == "full":
                recover(self, origin, records)
            self.outage.verify()
            calls = conclusions(report)
            ok = calls["independent_production"] != "INCONCLUSIVE"
            if report["mode"] == "full":
                ok = ok and calls["live_readiness"] == "FOUR_VERIFIED"
            report["status"] = "COMPLETE" if ok else "INCONCLUSIVE"
        except Exception as exc:
            report["status"] = "INCONCLUSIVE"
            # Preserve completed production when a later transfer or restore fails.
            if isinstance(exc, OutageFailure):
                report["outage_verified"] = False
            self.failure(exc, "run")
            raise
        finally:
            for row in report["exports"]:
                if row["status"] == "PENDING":
                    row.update(status="MISSED", reason="Run interrupted before successful publication")
            report["ended"] = utc()
            self.save()
        return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("probe", help="Read Calibration RPC and listing metadata only")
    live = commands.add_parser("run", help="Approved dedicated Linux host only")
    live.add_argument("--mode", required=True, choices=("continuity", "full"))
    live.add_argument("--work", type=Path, required=True)
    live.add_argument("--expires", type=int, required=True, help="Verified cloud deletion time, Unix UTC")
    verify = commands.add_parser("verify", help="Check a received bundle against authenticated pins")
    verify.add_argument("archive", type=Path)
    verify.add_argument("--sha256", required=True)
    verify.add_argument("--publisher", required=True)
    verify.add_argument("--partial", action="store_true", help="Check transport only, never score a run")
    args = parser.parse_args()
    if args.action == "probe":
        print(json.dumps(probe(), indent=2))
    elif args.action == "verify":
        status = verify_archive(args.archive, args.sha256, args.publisher, args.partial)
        print("Transport only" if args.partial else "Evidence verified", status)
    else:
        check(sys.platform == "linux", "Live mode requires remote Linux")
        os.umask(0o077)
        return Pilot(args.work, args.mode, args.expires).execute()
    return 0


if __name__ == "__main__":
    sys.exit(main())
