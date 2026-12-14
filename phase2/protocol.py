"""Calibration-only clocks. All chain proofs use the hash-pinned Phase 1 primitives."""
import time
from datetime import datetime, timezone

import chain
from snapshot import GENESIS_SECONDS, check

REFERENCE = chain.PUBLIC_RPC
NETWORK_VERSION = 29
INTERVAL = 240
CADENCE = 30
ORDER = (("lotus", "mirror"), ("lotus", "independent"),
         ("forest", "independent"), ("forest", "mirror"))


class Reference(chain.Rpc):
    """GLIF sometimes reports an upstream connection failure on F3 reads."""
    def __init__(self, log):
        super().__init__(REFERENCE)
        self.log = log

    def __call__(self, method, *args):
        if method != "F3GetLatestCertificate":
            return super().__call__(method, *args)
        start = time.monotonic()
        for attempt in range(1, 9):
            try:
                response = super().__call__(method, *args)
            except chain.Unavailable as exc:
                elapsed = time.monotonic() - start
                self.log("reference_rpc_error", method=method, attempt=attempt,
                         elapsed_s=round(elapsed, 3), error=str(exc)[:120])
                if not str(exc).endswith("RPC error 1") or elapsed >= 7 or attempt == 8:
                    raise
                time.sleep(0.25)
            else:
                check(time.monotonic() - start <= 10, "Independent F3 observation timed out")
                return response


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def epoch():
    return int((time.time() - GENESIS_SECONDS) // 30)


def targets(cutoff, mode):
    # A full 240 epochs elapse before the first target. Never cross an old target
    # by rounding down or emit a previously missed file to fill an empty slot.
    return [cutoff + i * INTERVAL for i in range(1, {"full": 13, "continuity": 4}[mode])]


def check_version(rpc, head):
    chain.calibration(rpc)
    check(rpc("StateNetworkVersion", head["Cids"]) == NETWORK_VERSION,
          "Unexpected network upgrade. Recheck the release pins.")


def view(rpc):
    head = rpc("ChainHead")
    chain.summary(head)
    cert = rpc("F3GetLatestCertificate")
    mark = chain.cert_head(cert)
    return {"time": utc(), "head": head["Height"], "cids": chain.key(head["Cids"]),
            "f3": mark["Epoch"], "instance": cert["GPBFTInstance"], "certificate": cert}


def ref_view(reference):
    ref = view(reference)
    check(0 <= epoch() - ref["head"] <= 5 and 0 <= ref["head"] - ref["f3"] <= 120,
          "Stale, future or inconsistent independent reference")
    return ref


def links(cids):
    return [{"/": c} for c in cids]


def ancestor(rpc, height, start):
    return chain.summary(rpc("ChainGetTipSetByHeight", height, start))


def certified_tip(rpc, observation):
    mark = chain.cert_head(observation["certificate"])
    child = chain.summary(rpc("ChainGetTipSet", mark["Key"]))
    check(child["height"] == mark["Epoch"] and child["cids"] == chain.key(mark["Key"]),
          "Certificate tipset disagrees with its header")
    return child


def shared_anchor(local, reference, node, ref):
    # The lower certificate directly certifies the child. Walk BOTH canonical
    # chains and BOTH certificate chains to it, including when heights are equal.
    lower = min((node, ref), key=lambda obs: obs["f3"])
    height = lower["f3"]
    check(0 <= ref["head"] - height <= 30, "Shared finality is too old")
    child = None
    for rpc, obs in ((reference, ref), (local, node)):
        tip = certified_tip(rpc, obs)
        for start in (links(obs["cids"]), links(tip["cids"])):
            found = ancestor(rpc, height, start)
            check(found["height"] == height, "Missing shared certified height")
            if child is None:
                child = found
            check(child == found, "Ordered finalized tipsets or parent commitments disagree")
        if obs["f3"] == height:
            check(child == tip, "Shared child differs from certificate")
    parent = chain.summary(reference("ChainGetTipSet", links(child["parents"])))
    check(parent["cids"] == child["parents"] and parent["height"] < height,
          "Missing direct parent of the shared child")
    return {"parent": parent, "child": child, "cert": lower["certificate"],
            "genesis": chain.GENESIS}


def check_export_tip(local, reference, node, ref, target, cutoff):
    check(target > cutoff and target <= epoch() <= target + 30, "Outside live export window")
    check(abs(node["head"] - ref["head"]) <= 5, "Producer is behind the live reference")
    versions = []
    for rpc, obs in ((local, node), (reference, ref)):
        check(min(obs["head"], obs["f3"]) >= target, "Target has yet to finalize")
        cert_tip = certified_tip(rpc, obs)
        for start in (links(obs["cids"]), links(cert_tip["cids"])):
            versions.append(ancestor(rpc, target, start))
    tip = versions[0]
    check(all(found == tip for found in versions), "Export target ancestry mismatch")
    check(cutoff < tip["height"] <= target, "Null epochs reached cutoff or wrong export height")
    return tip


def progressed(samples):
    """Count only consecutive 30-second samples spanning actual finality progress."""
    if len(samples) < 3:
        return False
    a, b, c = samples[-3:]
    for row in (a, b, c):
        if not row.get("anchor") or abs(row["lag"]) > 5:
            return False
    for before, after in ((a, b), (b, c)):
        if not 28 <= after["elapsed_s"] - before["elapsed_s"] <= 32:
            return False
        for who in ("local", "reference"):
            for k in ("f3", "instance"):
                check(after[who][k] >= before[who][k], "F3 regression")
    for who in ("local", "reference"):
        if any(c[who][key] <= a[who][key] for key in ("instance", "f3", "head")):
            return False
    return True


def observe(local, reference, samples, start, *, ref=None, node=None):
    ref = ref or ref_view(reference)
    row = {"at": utc(), "elapsed_s": round(time.monotonic() - start, 3), "reference": ref}
    samples.append(row)
    node = node or view(local)
    row.update(local=node, lag=ref["head"] - node["head"])
    # F3 can lead an importing node's canonical head by many epochs.
    shared = min(node["f3"], ref["f3"])
    if abs(row["lag"]) > 5 or shared > node["head"] or ref["head"] - shared > 30:
        return False
    row["anchor"] = shared_anchor(local, reference, node, ref)
    if not progressed(samples):
        return False
    proof = chain.confirm(local, row["anchor"], {"Height": node["head"], "Cids": links(node["cids"])},
                          node["certificate"])
    check(epoch() - ref["head"] <= 5 and epoch() - shared <= 35, "Readiness proof went stale")
    row["proof"] = proof
    return True


def compare(trials, field):
    result = {}
    for client in ("lotus", "forest"):
        times = {r["case"]: r[field] for r in trials if r["client"] == client}
        old, new = times["mirror"], times["independent"]
        delta = round(old - new, 3)
        result[client] = dict(seconds_saved=delta, percent_saved=round(100 * delta / old, 3),
                              passes=delta >= 600 and delta * 5 >= old)
    return result


def conclusions(report):
    result = {"independent_production": "INCONCLUSIVE", "cross_client_correctness": "INCONCLUSIVE",
              "live_readiness": "INCONCLUSIVE", "day_comparison": "INCONCLUSIVE"}
    rows = report["exports"]
    good = [r for r in rows if r.get("published_at")]
    consecutive = any(b["target"] == a["target"] + INTERVAL and c["target"] == b["target"] + INTERVAL
                      for a, b, c in zip(good, good[1:], good[2:]))
    if not (report.get("outage_verified") and report.get("drill") and consecutive):
        return result
    result["independent_production"] = "AT_LEAST_THREE_SUCCESSIVE_PUBLICATIONS"
    if report["mode"] == "continuity":
        result["day_comparison"] = "OUT_OF_SCOPE"
        return result
    trials = report["restores"]
    if [(r["client"], r["case"]) for r in trials] != list(ORDER):
        return result
    if all(r.get("fixed_proof") and r.get("fixed_s") for r in trials):
        result["cross_client_correctness"] = "FOUR_FIXED_CHECKPOINTS"
        result["checkpoint_comparison"] = compare(trials, "fixed_s")
    if not all(r.get("status") == "VERIFIED" and r.get("live_s") and r.get("fixed_proof")
               for r in trials):
        return result
    result["live_readiness"] = "FOUR_VERIFIED"
    result["live_comparison"] = compare(trials, "live_s")
    if (report.get("frozen_s", 0) >= 86400 and report.get("gap_epochs", 0) >= 2880
            and len(rows) == 12 and good[-1] == rows[-1]):
        for label, metric in (("day_comparison", "checkpoint_comparison"),
                              ("live_threshold", "live_comparison")):
            result[label] = ("MET" if any(c["passes"] for c in result[metric].values())
                             else "BELOW_THRESHOLD")
    return result
