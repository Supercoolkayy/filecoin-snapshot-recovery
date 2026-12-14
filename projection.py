"""Select the public fields from this one pinned Calibration capture. No file writes."""
import json
from zipfile import ZipFile

ARCHIVE_SHA256 = "46e689c57dbbaf291183b2211933e57f757ca8bd64bf735cb145de083b39ca8e"
KEY_SHA256 = "730a4c2b9163f0886033025943af020a94406cc2d6e5631443d6fbc7e8cf7dc9"


def pick(data, fields):
    return {key: data[key] for key in fields.split()}


def results(run):
    selected = pick(run, "status mode reference binaries source_sha256 public_key_sha256 "
                    "cutoff_at cutoff_head outage_verified frozen_s gap_epochs drill "
                    "producer_stopped_at transfers anchor conclusions")
    selected["cache"] = pick(run["cache"], "parameters actor_bundle")
    selected["mirror_id"] = run["mirror"]["sha256"]
    selected["bootstrap"] = {"observations": run["bootstrap"]["observations"][-3:]}
    selected["exports"] = []
    for i, item in enumerate(run["exports"]):
        row = pick(item, "target status height start_epoch peers started produced_at published_at "
                   "size sha256 validated_at export_s validation_s publication_s")
        row["tip"] = pick(item["tip"], "cids")
        row["source"] = pick(item["source"], "head instance")
        if i:
            row.update(pick(item, "produced_spacing_s published_spacing_s"))
        selected["exports"].append(row)
    selected["restores"] = []
    for item in run["restores"]:
        row = pick(item, "client case height status started import_s fixed_s live_s fixed_proof")
        row["observations"] = item["observations"][-3:]
        selected["restores"].append(row)
    return selected


def probes(events):
    """Keep relative route identity without copying remote addresses or firewall records."""
    routes = {}
    fields = {"block": "at event", "probe_before": "at event status",
              "probe_after": "at event errno", "rules_checked": "at event probes rejects"}
    for event in events:
        kind = event["event"]
        if kind in fields:
            row = pick(event, fields[kind])
            if kind.startswith("probe_"):
                row["route"] = routes.setdefault(event["url"], len(routes) + 1)
            yield row


def project(archive):
    """Caller checks the complete ZIP digest and the original verifier first."""
    with ZipFile(archive) as z:
        report = results(json.loads(z.read("metrics.json")))
        raw = map(json.loads, z.read("redacted-events.jsonl").splitlines())
        records = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in probes(raw))
    return {"results.json": (json.dumps(report, indent=2) + "\n").encode(),
            "probes.jsonl": records.encode()}
