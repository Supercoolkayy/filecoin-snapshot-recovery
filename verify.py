"""Offline integrity and consistency checks for the December 2026 Calibration run."""
import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from zipfile import ZipFile

from projection import ARCHIVE_SHA256, KEY_SHA256, project

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "calibration"
sys.path.insert(0, str(ROOT / "phase2"))
from chain import cert_head, key
from evidence import source_hashes, verify_archive, verify_records
from origin import verify_signature
from snapshot import Blocked, check, digest

PINS = {
    "results.json": "cd7e3b44e60a34b0008323cf54371d2c167aad56affb85eb7cb9ab015622de21",
    "probes.jsonl": "fae7060b9f5b6e32437ffb84cd9128233084c684f04cdfeacca304ac0e4eb13a",
}


def read_manifest(data, sha, case):
    check(re.fullmatch("[0-9a-f]{64}", sha), "Bad manifest ID")
    directory = data / "manifests" / sha
    check({p.name for p in directory.iterdir()} == {"manifest.json", "manifest.sig"},
          "Unexpected manifest directory contents")
    path = directory / "manifest.json"
    verify_signature(data / "publisher.pem", KEY_SHA256, path, directory / "manifest.sig")
    m = json.loads(path.read_bytes())
    check(m["sha256"] == sha and m["publisher_sha256"] == KEY_SHA256
          and m["network"] == "calibrationnet" and m["case"] == case
          and m["metadata"]["version"] == 2 and m["metadata"]["f3_data"]
          and m["links"] == 2000 and m["state_epochs"] == 60, "Invalid signed metadata")
    return m


def attach_manifests(data, run):
    run["mirror"] = read_manifest(data, run["mirror_id"], "mirror")
    check(run["mirror"]["height"] == 4327200 and run["cutoff_head"] == 4327339,
          "Wrong starting heights")
    rows = run["exports"]
    check(len(rows) == 12, "Expected twelve exports")
    seen = {run["mirror_id"]}
    previous = None
    gaps = []
    parse = datetime.fromisoformat
    for i, row in enumerate(rows, 1):
        sha = row["sha256"]
        check(sha not in seen, "Repeated snapshot")
        seen.add(sha)
        m = read_manifest(data, sha, "independent")
        row["manifest"] = m
        check(row["status"] == "PUBLISHED" and row["height"] == run["cutoff_head"] + 240 * i
              and row["target"] == row["height"] and row["source"]["head"] == m["source_head"]
              and all(row[k] == m[k] for k in ("height", "target", "produced_at", "validated_at",
                                               "validation_s", "size")), "Export disagrees with manifest")
        times = [parse(t) for t in (run["cutoff_at"], row["started"], m["produced_at"],
                                    m["validated_at"], m["signed_at"], row["published_at"],
                                    run["producer_stopped_at"])]
        check(times == sorted(times), "Invalid publication timeline")
        if previous:
            for step in ("produced", "published"):
                field = step + "_at"
                gap = (parse(row[field]) - parse(previous[field])).total_seconds()
                check(gap > 0 and gap == row[step + "_spacing_s"], "Spacing mismatch")
            gaps.append(row["published_spacing_s"])
        previous = row
    check({x.name for x in (data / "manifests").iterdir()} == seen, "Wrong manifest set")
    return gaps


def check_events(events):
    check([r["event"] for r in events[:5]] == ["probe_before"] * 4 + ["block"],
          "Missing pre-block observations")
    check([r["route"] for r in events[:4]] == [1, 2, 3, 4]
          and [r["status"] for r in events[:4]] == [200, 302, 206, 206], "Bad pre-block response")
    pending, rounds = Counter(), 0
    for event in events:
        if "route" in event:
            event["url"] = event["route"]  # Original verifier compares route identities.
    for event in events[5:]:
        if event["event"] == "probe_after":
            check(event["errno"] == 111, "Probe was not refused")
            pending[event["route"]] += 1
        else:
            check(event["event"] == "rules_checked" and pending == {1: 3, 2: 3, 3: 3, 4: 3}
                  and event["rejects"] >= event["probes"] == 12, "Incomplete probe round")
            rounds += 1
            pending.clear()
    check(rounds == 299 and not pending, "Wrong probe count")
    return rounds


def check_observations(samples):
    check(len(samples) == 3, "Expected three readiness observations")
    for sample in samples:
        local, ref = sample["local"], sample["reference"]
        anchor = sample["anchor"]
        child = anchor["child"]
        check(sample["lag"] == ref["head"] - local["head"]
              and child["height"] == min(local["f3"], ref["f3"]) <= local["head"]
              and 0 <= ref["head"] - child["height"] <= 30
              and child["parents"] == anchor["parent"]["cids"]
              and anchor["parent"]["height"] < child["height"], "Inconsistent shared tipset")
        check(anchor["cert"] in (local["certificate"], ref["certificate"])
              and cert_head(anchor["cert"])["Epoch"] == child["height"],
              "Shared certificate differs from observations")
        for node in (local, ref):
            tip = cert_head(node["certificate"])
            check(tip["Epoch"] == node["f3"]
                  and node["certificate"]["GPBFTInstance"] == node["instance"],
                  "Inconsistent finality observation")
            if tip["Epoch"] == child["height"]:
                check(key(tip["Key"]) == child["cids"], "Wrong finalized block order")
    last = samples[-1]
    check(last["proof"]["certificate"] == last["local"]["certificate"]
          and last["proof"]["head_height"] == last["local"]["head"],
          "Readiness proof differs from final observation")


def check_original(data, original):
    check(verify_archive(original, ARCHIVE_SHA256, KEY_SHA256) == "COMPLETE",
          "Incomplete private capture")
    with ZipFile(original) as archive:
        for name in archive.namelist():
            if name.startswith("scripts/"):
                path = ROOT / "phase2" / name.removeprefix("scripts/")
            elif name == "publisher.pem" or name.startswith("manifests/"):
                path = data / name
            else:
                continue
            check(path.read_bytes() == archive.read(name), f"Original bytes differ for {name}")
    for name, payload in project(original).items():
        check(payload == (data / name).read_bytes(), f"Projection differs for {name}")
    print("Original capture and public extracts match.")


def verify(data=DATA, original=None):
    for name, pin in PINS.items():
        check(digest(data / name) == pin, f"{name} differs from this release")
    run = json.loads((data / "results.json").read_bytes())
    check(run["source_sha256"] == source_hashes(), "Executed source differs")
    check(run["public_key_sha256"] == KEY_SHA256 and run["mode"] == "full", "Wrong run")
    events = [json.loads(line) for line in (data / "probes.jsonl").read_bytes().splitlines()]
    rounds = check_events(events)
    gaps = attach_manifests(data, run)
    verify_records(run, events)
    check_observations(run["bootstrap"]["observations"])
    for row in run["restores"]:
        check_observations(row["observations"])
    times = [datetime.fromisoformat(event["at"]) for event in events]
    check(times == sorted(times)
          and times[3] <= datetime.fromisoformat(run["cutoff_at"]) <= times[4]
          and times[4] < datetime.fromisoformat(run["exports"][0]["started"])
          and times[-1] >= datetime.fromisoformat(run["restores"][-1]["observations"][-1]["at"]),
          "Probe timeline does not cover the experiment")
    check(run["anchor"]["parent"]["height"] == 4330264
          and run["anchor"]["child"]["height"] == 4330265, "Unexpected checkpoint")
    check(all(row["started"] > run["producer_stopped_at"] and
              all(abs(s["lag"]) <= 1 for s in row["observations"]) for row in run["restores"]),
          "Restore timeline or final lag mismatch")
    comparisons = run["conclusions"]
    for metric in ("checkpoint_comparison", "live_comparison"):
        check(all(row["passes"] for row in comparisons[metric].values()), "Savings below threshold")
    if original:
        check_original(data, original)
    print(f'PASS  {len(run["source_sha256"])} source hashes, 13 signed manifests, 12 scheduled exports')
    print(f'      {rounds} recorded probe rounds, {rounds * 12:,} refusals')
    production = [r["produced_spacing_s"] for r in run["exports"][1:]]
    for label, intervals in (("production", production), ("publication", gaps)):
        print(f'      {sum(x > 7200 for x in intervals)}/{len(intervals)} {label} gaps over 2 h, '
              f'longest {max(intervals):.3f} s')
    print("PASS  Four recorded restores agree at epoch 4,330,264 and pass the readiness checks")
    for client, row in comparisons["live_comparison"].items():
        print(f'      {client.title()} saved {row["seconds_saved"]:.3f} s ({row["percent_saved"]:.2f}%)')
    print("Offline review only. No node replay, snapshot download or independent F3 signature check.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, help="Optional private ZIP for local cross-check")
    args = parser.parse_args()
    try:
        verify(original=args.original)
    except (OSError, ValueError, KeyError, IndexError, TypeError, Blocked, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL  {exc}")
