"""Fresh client homes for the producer and four counterbalanced restores."""
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import chain
import clients
from origin import BODY
from protocol import CADENCE, ORDER, check_version, epoch, links, observe, ref_view, utc
from snapshot import Blocked, check, verify_file


def env_for(home, root):
    env = clients.isolated_env(home, root / "proofs")
    env["FOREST_ACTOR_BUNDLE_PATH"] = str(root / "actors.car.zst")
    return env


@contextmanager
def launch(run, client, source, row, producer=False):
    with tempfile.TemporaryDirectory(dir=run.root, prefix="clean-") as tmp:
        home = Path(tmp)
        port = clients.free_port()
        importing, running = clients.commands(client, run.binaries[client]["exe"], home, source, port)
        check("--auto-download-snapshot" not in importing + running, "Automatic download enabled")
        if producer:
            running += ["--save-token", str(home / "export.jwt")]
        log = run.root / "private" / (client + "-" + row["case"] + ".log")
        env = env_for(home, run.root)
        local = chain.Rpc(f"http://127.0.0.1:{port}/rpc/v1")
        row.update(started=utc(), epoch_at_start=epoch(), rpc_retries=0)
        start = time.monotonic()
        deadline = min(start + 7200, run.deadline)
        try:
            clients.checked_process(importing, env, home, log, deadline)
            row["import_s"] = round(time.monotonic() - start, 3)
            with clients.child_process(running, env, home, log) as proc:
                yield home, local, proc, start, deadline, port
        finally:
            row["elapsed_including_shutdown_s"] = round(time.monotonic() - start, 3)


def retry_local(row, exc):
    row["rpc_retries"] += 1
    row["last_rpc_issue"] = str(exc)
    check("RPC error -32601" not in str(exc), "Required method unavailable")


def measure(run, session, row, fixed=None):
    """Keep the node running across both clocks. A failed reference ends this trial."""
    home, local, proc, start, deadline, _ = session
    samples = row["observations"] = []
    checked = False
    due = time.monotonic()
    while True:
        clients.check_time(proc, deadline, home, "sync")
        run.tick()
        poll = time.monotonic() >= due
        if poll:
            due += CADENCE
            ref = ref_view(run.ref)
        try:
            head = local("ChainHead")
            if not checked:
                check_version(local, head)
                check(head["Height"] >= row["height"] - 2, "Client started below input")
                row.update(first_head=head["Height"], first_rpc_s=round(time.monotonic() - start, 3))
                checked = True
            if fixed and "fixed_s" not in row and head["Height"] >= fixed["child"]["height"]:
                cert = local("F3GetLatestCertificate")
                if chain.cert_head(cert)["Epoch"] >= fixed["child"]["height"]:
                    proof = chain.confirm(local, fixed, head, cert)
                    clients.check_time(proc, deadline, home, "fixed checkpoint")
                    row.update(fixed_proof=proof, fixed_s=round(time.monotonic() - start, 3))
                    run.log("fixed", case=row["case"], client=row["client"], seconds=row["fixed_s"])
            if poll:
                if observe(local, run.ref, samples, start, ref=ref):
                    check(not fixed or row.get("fixed_proof"), "Live check preceded fixed verification")
                    clients.check_time(proc, deadline, home, "live readiness")
                    row["live_s"] = round(time.monotonic() - start, 3)
                    return
        except chain.Unavailable as exc:
            # Only the local daemon may be starting up. Failure of an independent
            # observation or a required proof cannot be used to earn a pass.
            if run.ref.host in str(exc):
                raise
            retry_local(row, exc)
            if poll:
                if not samples or samples[-1]["reference"] is not ref:
                    samples.append(dict(at=utc(), elapsed_s=round(time.monotonic() - start, 3),
                                        reference=ref, head=head["Height"] if checked else None))
                samples[-1]["rpc_error"] = str(exc)
                samples[-1].pop("anchor", None)
        if poll:
            run.save()
        now = time.monotonic()
        if now >= due:
            due = now + CADENCE
        delay = due - now
        if not checked or (fixed and "fixed_s" not in row):
            delay = min(delay, clients.POLL_SECONDS)
        time.sleep(max(0, delay))


def pin_after_inputs(run, newest):
    deadline = min(run.deadline, time.monotonic() + 1800)
    while time.monotonic() < deadline:
        run.tick()
        ref = ref_view(run.ref)
        if ref["f3"] > newest:
            child = chain.summary(run.ref("ChainGetTipSet", chain.cert_head(ref["certificate"])["Key"]))
            parent = chain.summary(run.ref("ChainGetTipSet", links(child["parents"])))
            if parent["height"] > newest:
                return chain.checkpoint(run.ref, newest)
        run.log("await_checkpoint", input_height=newest, reference=ref)
        time.sleep(CADENCE)
    raise Blocked("No certified direct parent newer than both inputs before timeout")


def recover(run, origin, records):
    report = run.report
    newest = records["independent"]["height"]
    report["gap_epochs"] = newest - records["mirror"]["height"]
    inputs = {}
    with origin.serving() as url:
        for case, manifest in records.items():
            folder = run.root / ("retrieved-" + case)
            report["transfers"][case] = origin.retrieve(url, manifest, folder)
            inputs[case] = folder / BODY
    run.outage.verify()
    check_version(run.ref, run.ref("ChainHead"))
    anchor = report["anchor"] = pin_after_inputs(run, newest)
    run.save()
    for client, case in ORDER:
        info = records[case]
        row = dict(client=client, case=case, height=info["height"], status="INCONCLUSIVE")
        report["restores"].append(row)
        run.outage.verify()
        try:
            run.check_cache()
            verify_file(inputs[case], info)
            check(0 < epoch() - newest <= 480, "Newer input is stale")
            with launch(run, client, inputs[case], row) as session:
                measure(run, session, row, anchor)
            run.check_cache()
            row["status"] = "VERIFIED"
        except (Blocked, chain.Unavailable, TimeoutError) as exc:
            row["failure"] = run.failure(exc, f"{client}-{case}")
        finally:
            run.outage.verify()
            run.save()
