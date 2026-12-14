"""Live Forest producer. No export-from-archive path and no historical fill."""
import shutil
import subprocess
import time
from pathlib import Path

import chain
import clients
import snapshot
from origin import Origin, metadata
from protocol import (check_export_tip, check_version, epoch, links, ref_view, targets, utc, view)
from recovery import env_for, launch, measure
from snapshot import Blocked, GIB, check, digest, published_digest, verify_file


def command(run, program, args, *, env=None, timeout=1800):
    start = time.monotonic()
    if env is None:
        env = env_for(run.root, run.root)
    exe = run.binaries[program]["exe"]
    remaining = run.deadline - start
    check(remaining > 0, "Run deadline reached")
    result = subprocess.run([exe, *args], env=env, stdin=subprocess.DEVNULL,
                            cwd=run.root, capture_output=True, timeout=min(timeout, remaining))
    # Arbitrary daemon text remains private. Export the operation, code and duration.
    with (run.root / "private" / "commands.log").open("ab") as out:
        out.write(result.stdout + result.stderr)
    run.log("command", tool=program, operation=" ".join(args[:2]), code=result.returncode,
            seconds=round(time.monotonic() - start, 3))
    check(result.returncode == 0, program + " failed during " + " ".join(args[:2]))
    return result.stdout.decode()


def prepare(run):
    clients.warm_params(run.root, run.binaries, run.root / "private" / "warm.log")
    command(run, "forest-tool", ["state-migration", "actor-bundle", str(run.root / "actors.car.zst")])
    run.save()


def validate(run, source, info, tip):
    start = time.monotonic()
    verify_file(source, info)
    raw = command(run, "forest-tool", ["archive", "metadata", str(source)])
    data = metadata(raw, tip["cids"])
    args = ["snapshot", "validate", "--check-network", "calibnet", "--check-links", "2000",
            "--check-stateroots", "60", "--fail-fast", str(source)]
    output = command(run, "forest-tool", args, timeout=3600)
    check("Snapshot is valid" in output, "Missing Forest validation result")
    info.update(validation_s=round(time.monotonic() - start, 3), validated_at=utc(),
                metadata=data, links=2000, state_epochs=60)
    return info


def download_latest(run, role):
    info = snapshot.live_pair()["fresh"]
    folder = run.root / role
    folder.mkdir()
    info["download"] = snapshot.download(folder, info)
    file = folder / info["name"]
    ref = ref_view(run.ref)
    tip = chain.summary(run.ref("ChainGetTipSetByHeight", info["height"], links(ref["cids"])))
    check(tip["height"] == info["height"], "Primary height not on the reference chain")
    info["case"] = role
    return file, validate(run, file, info, tip)


def select_mirror(run, seed, seed_info):
    for attempt in range(3):
        latest = snapshot.live_pair()["fresh"]
        if latest["sha256"] == seed_info["sha256"]:
            check(latest["height"] == seed_info["height"], "Primary relabelled the seed")
            file, info = seed, dict(seed_info)
        else:
            file, info = download_latest(run, f"candidate-{attempt}")
        info["case"] = "mirror"
        current = snapshot.live_pair()["fresh"]
        if current["sha256"] == info["sha256"]:
            check(0 <= epoch() - info["height"] <= 480, "Stale mirror at cutoff")
            return file, info
        run.log("mirror_advanced_during_validation", height=info["height"])
    raise Blocked("Mirror changed repeatedly during validation")


def await_slot(run, session, target):
    """A health poll cannot consume a future slot. Recheck before sign-off."""
    home, local, proc, _, _, port = session
    health_due = 0
    while True:
        clients.check_time(proc, run.deadline, home, "producer")
        run.tick()
        now = epoch()
        check(now <= target + 30, "Target missed, no backfill")
        if now >= target or time.monotonic() >= health_due:
            health_due = time.monotonic() + 300
            try:
                node, ref = view(local), ref_view(run.ref)
                run.log("producer_health", node=node, reference=ref,
                        peers=len(local("NetPeers") or []))
            except (Blocked, chain.Unavailable) as exc:
                run.log("health_inconclusive", target=target, epoch=now, reason=str(exc)[:120])
            else:
                if (now >= target and abs(node["head"] - ref["head"]) <= 5
                        and min(node["f3"], ref["f3"], node["head"], ref["head"]) >= target):
                    return node, ref
        time.sleep(15)


def export(run, session, row, origin):
    home, local, proc, _, _, port = session
    target = row["target"]
    node, ref = await_slot(run, session, target)
    check_version(local, {"Cids": links(node["cids"])})
    check_version(run.ref, {"Cids": links(ref["cids"])})
    peers = len(local("NetPeers") or [])
    check(peers > 0, "No producer peers")
    tip = check_export_tip(local, run.ref, node, ref, target, run.report["cutoff_head"])
    height = tip["height"]
    row.update(height=height, null_epochs=target - height, source=node, reference=ref, peers=peers,
               tip=tip, started=utc(), start_epoch=epoch())
    check(height > run.report["mirror"]["height"], "Export is not newer than mirror")
    check(row["start_epoch"] <= target + 30, "Late export start")
    dest = run.root / f"export-{target}.forest.car.zst"
    check(not dest.exists() and not dest.is_symlink(), "Export already exists")
    env = env_for(home, run.root)
    token = (home / "export.jwt").read_text().strip()
    check(token, "Missing local export authority")
    env["FULLNODE_API_INFO"] = f"{token}:/ip4/127.0.0.1/tcp/{port}/http"
    start = time.monotonic()
    output = command(run, "forest-cli", ["snapshot", "export", "--tipset", str(height),
                                         "--format", "v2", "--depth", "2000",
                                         "--output-path", str(dest)], env=env, timeout=3600)
    check("Export completed." in output and dest.is_file(), "Export cancelled or incomplete")
    row.update(produced_at=utc(), export_s=round(time.monotonic() - start, 3))
    run.save()
    checksum = published_digest(Path(str(dest) + ".sha256sum").read_text(), dest.name)
    info = dict(case="independent", height=height, target=target, size=dest.stat().st_size,
                sha256=checksum, source_head=node["head"], produced_at=row["produced_at"])
    check(0 < info["size"] < 32 * GIB, "Unexpected export size")
    row.update(size=info["size"], sha256=checksum)
    validate(run, dest, info, tip)
    row.update(validation_s=info["validation_s"], validated_at=info["validated_at"])
    check(info["metadata"]["last_instance"] >= node["instance"], "Exported F3 data is stale")
    if not run.report.get("drill"):
        run.report["drill"] = origin.drill(dest, info, run.root / "private" / "quarantine.bin")
    clients.check_time(proc, run.deadline, home, "publication")
    publishing = time.monotonic()
    record = origin.publish(dest, info)
    row.update(manifest=record, published_at=utc(), status="PUBLISHED",
               publication_s=round(time.monotonic() - publishing, 3))
    return record


def produce(run):
    report = run.report
    prepare(run)
    origin = Origin(run.root)
    report["public_key_sha256"] = origin.pin
    run.save()
    seed, report["seed"] = download_latest(run, "seed")
    bootstrap = report["bootstrap"] = dict(case="bootstrap", height=report["seed"]["height"],
                                           client="forest")
    verify_file(seed, report["seed"])
    with launch(run, "forest", seed, bootstrap, producer=True) as session:
        home, local, proc, *_ = session
        measure(run, session, bootstrap)
        file, mirror = select_mirror(run, seed, report["seed"])
        run.outage.discover(mirror["url"])
        report["cache"] = run.cache()
        report["mirror"] = origin.publish(file, mirror)
        check(snapshot.live_pair()["fresh"]["sha256"] == mirror["sha256"],
              "New mirror appeared before cutoff")
        # Block first, then sample the advancing head. Even if probing takes an
        # epoch, the first eligible export is strictly after this observed head.
        frozen = time.monotonic()
        report["cutoff_at"] = utc()
        run.outage.block()
        node, ref = view(local), ref_view(run.ref)
        check(abs(node["head"] - ref["head"]) <= 5 and len(local("NetPeers") or []) > 0,
              "Producer lost peers or head parity")
        common = min(node["head"], ref["head"]) - 2
        check(chain.summary(local("ChainGetTipSetByHeight", common, links(node["cids"]))) ==
              chain.summary(run.ref("ChainGetTipSetByHeight", common, links(ref["cids"]))),
              "Live chains disagree at cutoff")
        report.update(cutoff_head=node["head"], cutoff_local=node, cutoff_reference=ref)
        schedule = targets(node["head"], report["mode"])
        report["exports"] = [dict(target=t, status="PENDING") for t in schedule]
        run.save()
        newest = None
        for row in report["exports"]:
            run.outage.verify()
            try:
                newest = export(run, session, row, origin)
            except (Blocked, chain.Unavailable, subprocess.TimeoutExpired, OSError, ValueError) as exc:
                row.update(status="MISSED", failure=run.failure(exc, str(row["target"])))
            run.outage.verify()
            run.save()
            clients.check_time(proc, run.deadline, home, "producer")
            remaining = sum(r["status"] == "PENDING" for r in report["exports"])
            check(shutil.disk_usage(home).free >= (45 + remaining * 10) * GIB, "Low disk reserve")
        if report["mode"] == "full":
            while time.monotonic() - frozen < 86400:
                run.tick()
                time.sleep(10)
        report["frozen_s"] = round(time.monotonic() - frozen, 3)
        run.outage.verify()
        verify_file(file, mirror)
    report["producer_stopped_at"] = utc()
    report["outage_verified"] = True
    check(newest, "No independently published file")
    report["gap_epochs"] = newest["height"] - mirror["height"]
    run.save()
    return origin, {"mirror": report["mirror"], "independent": newest}
