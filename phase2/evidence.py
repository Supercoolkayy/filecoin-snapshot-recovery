"""Allowlisted evidence only. No recursive copies of private node directories."""
import hashlib
import json
import math
import re
import tempfile
from datetime import datetime
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import chain
from origin import verify_signature
from protocol import ORDER, conclusions, progressed, targets
from snapshot import check, digest

SOURCE = Path(__file__).resolve().parent
SCRIPTS = ("chain.py", "clients.py", "snapshot.py", "protocol.py", "origin.py", "filter.py", "collect.py",
           "outage.py", "producer.py", "recovery.py", "pilot.py", "evidence.py",
           "prepare-linux.sh", "setup.sh", "baseline.json", "phase1.diff", "test_pilot.py")


def source_hashes():
    return {name: digest(SOURCE / name) for name in SCRIPTS}


def spacing(rows):
    for name in ("produced", "published"):
        previous = None
        for row in rows:
            when = row.get(name + "_at")
            if when:
                stamp = datetime.fromisoformat(when)
                if previous:
                    row[name + "_spacing_s"] = (stamp - previous).total_seconds()
                previous = stamp


def summary(report):
    calls = report["conclusions"]
    rows = report["exports"]
    lines = ["# Calibration outage pilot", "",
             f"Mode {report['mode']}. Run status {report['status']}.",
             "One Forest producer used a ChainSafe seed. The outage applies on this host only.",
             "All transfers use the same loopback origin. The producer stops before timed restores.",
             "Only proof parameters and actor bundles are reused across clean client homes.", "",
             f"Independent production — {calls['independent_production']}.",
             f"Cross-client correctness — {calls['cross_client_correctness']}.",
             f"Live readiness — {calls['live_readiness']}.",
             f"24-hour checkpoint savings threshold — {calls['day_comparison']}.",
             f"Live savings threshold — {calls.get('live_threshold', 'UNASSESSED')}.", "",
             f"{sum('produced_at' in r for r in rows)} completed exports and "
             f"{sum('published_at' in r for r in rows)} signed publications from {len(rows)} targets.",
             "Each target is 240 epochs apart. Production and publication intervals are measured separately."]
    if "gap_epochs" in report:
        hours = report["gap_epochs"] / 120
        lines.append(f"Mirror held for {report['frozen_s']/3600:.3f} hours. "
                     f"The actual gap was {report['gap_epochs']} epochs ({hours:.3f} hours).")
    if report["mode"] == "continuity":
        lines.append("Continuity only. Day-long savings and client recovery remain untested.")
    for r in rows:
        lines.append(f"- Target {r['target']} reached {r.get('height', 'unknown')} — {r['status']}. "
                     f"Interval to production {r.get('produced_spacing_s', 'n/a')} s, "
                     f"to publication {r.get('published_spacing_s', 'n/a')} s.")
    if report["restores"]:
        lines += ["", "Both clocks start at import. Retrieval and hash checking are timed separately.",
                  "Readiness requires three 30-second samples, advancing F3 and a new state proof."]
    for r in report["restores"]:
        lines.append(f"- {r['client']} {r['case']} — {r['status']}. "
                     f"Fixed {r.get('fixed_s', 'unverified')} s, live {r.get('live_s', 'unverified')} s.")
    for name in ("checkpoint_comparison", "live_comparison"):
        for client, metric in calls.get(name, {}).items():
            lines.append(f"- {client} {name.replace('_',' ')} saved {metric['seconds_saved']} s "
                         f"({metric['percent_saved']}%) against the frozen mirror.")
    lines += ["", f"Failures recorded in metrics.json — {len(report['failures'])}.",
              "One origin, one host, one seed vendor and one reference limit these observations.",
              "Mainnet performance, provider diversity, sustained operation and demand from operators "
              "require separate evidence."]
    return "\n".join(lines) + "\n"


def write_archive(root, report):
    spacing(report["exports"])
    report["conclusions"] = conclusions(report)
    draft = root / "capture.partial"
    with ZipFile(draft, "w", compression=ZIP_DEFLATED) as z:
        z.writestr("summary.md", summary(report))
        z.writestr("metrics.json", json.dumps(report, indent=2, allow_nan=False))
        z.write(root / "events.jsonl", "redacted-events.jsonl")
        for name in SCRIPTS:
            z.write(SOURCE / name, "scripts/" + name)
        if "public_key_sha256" in report:
            z.write(root / "publisher.pem", "publisher.pem")
        for item in (root / "origin").glob("*"):
            if item.is_dir() and re.fullmatch("[a-f0-9]{64}", item.name):
                for name in ("manifest.json", "manifest.sig"):
                    z.write(item / name, f"manifests/{item.name}/{name}")
    target = root / "phase2-evidence.zip"
    draft.replace(target)
    return digest(target)


def verify_proof(anchor, proof):
    child, parent = anchor["child"], anchor["parent"]
    mark = chain.cert_head(anchor["cert"])
    check(anchor["genesis"] == chain.GENESIS and child["height"] == mark["Epoch"]
          and child["cids"] == chain.key(mark["Key"])
          and child["parents"] == parent["cids"] and parent["height"] < child["height"],
          "Broken checkpoint ancestry")
    check(proof["cids"] == parent["cids"] and proof["child_cids"] == child["cids"]
          and proof["height"] == parent["height"] and proof["head_height"] >= child["height"]
          and proof["computed_root"] == child["parent_state_root"]
          and chain.cert_head(proof["certificate"])["Epoch"] == proof["f3_height"] >= child["height"]
          and proof["certificate"]["GPBFTInstance"] >= anchor["cert"]["GPBFTInstance"],
          "Broken local proof")


def client_pins():
    return json.loads((SOURCE / "baseline.json").read_bytes())["binaries"]


def verify_records(report, events):
    check(report["status"] == "COMPLETE" and report["outage_verified"], "Incomplete outage run")
    check(report["mode"] in ("full", "continuity"), "Unexpected mode")
    pins = client_pins()
    check(all(report["binaries"][name] == record for name, record in pins.items()),
          "Client release or executable hash mismatch")
    for name in ("forest-cli", "forest-tool"):
        utility = report["binaries"][name]
        check("0.40.0" in utility["version"] and re.fullmatch("[0-9a-f]{64}", utility["sha256"]),
              "Missing Forest utility pin")
    check(report["cache"]["parameters"] and report["cache"]["actor_bundle"]
          and report["producer_stopped_at"], "Missing preparation evidence")
    boot = report["bootstrap"]["observations"]
    check(progressed(boot), "Unverified producer readiness")
    verify_proof(boot[-1]["anchor"], boot[-1]["proof"])
    rows = report["exports"]
    check([r["target"] for r in rows] == targets(report["cutoff_head"], report["mode"]),
          "Incomplete schedule")
    check(all(r["status"] in ("PUBLISHED", "MISSED") for r in rows), "Missing target outcome")
    check(report["conclusions"] == conclusions(report) and
          report["conclusions"]["independent_production"] != "INCONCLUSIVE", "Production inconclusive")
    check(any(e["event"] == "block" for e in events) and
          any(e["event"] == "rules_checked" and e["rejects"] >= e["probes"] > 0 for e in events),
          "Outage observations missing")
    before = {e["url"] for e in events if e["event"] == "probe_before"}
    after = {e["url"] for e in events if e["event"] == "probe_after"}
    check(before and before == after, "Incomplete before and after probes")
    drill = report["drill"]
    check(drill["before"] == drill["after"] and drill["original"] != drill["quarantined"],
          "Invalid quarantine drill")
    published = [r for r in rows if r["status"] == "PUBLISHED"]
    seen = {report["mirror"]["sha256"]}
    for row in published:
        item = row["manifest"]
        check(row["sha256"] == item["sha256"] and row["sha256"] not in seen and
              row["target"] <= row["start_epoch"] <= row["target"] + 30 and
              report["cutoff_head"] < row["height"] == item["height"] <= row["target"]
              and row["tip"]["cids"] == item["metadata"]["head"] and row["peers"] > 0
              and item["metadata"]["last_instance"] >= row["source"]["instance"]
              and item["links"] == 2000 and item["state_epochs"] == 60, "Invalid export")
        seen.add(row["sha256"])
    newest = published[-1]["manifest"]
    check(newest["height"] - report["mirror"]["height"] == report["gap_epochs"], "Wrong gap")
    if report["mode"] == "continuity":
        check(not report["restores"], "Unexpected continuity restore")
        return
    check(report["frozen_s"] >= 86400 and report["anchor"]["parent"]["height"] > newest["height"],
          "Short hold or old checkpoint")
    check(report["transfers"]["mirror"]["id"] == report["mirror"]["sha256"]
          and report["transfers"]["independent"]["id"] == newest["sha256"], "Wrong transfer")
    check([(r["client"], r["case"]) for r in report["restores"]] == list(ORDER),
          "Missing or reordered restore")
    for row in report["restores"]:
        samples = row["observations"]
        check(row["height"] == (report["mirror"] if row["case"] == "mirror" else newest)["height"],
              "Restore input height mismatch")
        check(row["status"] == "VERIFIED" and math.isfinite(row["live_s"])
              and 0 < row["import_s"] <= row["fixed_s"] <= row["live_s"]
              and progressed(samples), "Incomplete restore")
        verify_proof(report["anchor"], row["fixed_proof"])
        for sample in samples[-3:]:
            check(sample["lag"] == sample["reference"]["head"] - sample["local"]["head"]
                  and sample["anchor"]["child"]["height"] == min(sample["local"]["f3"],
                                                                  sample["reference"]["f3"]),
                  "Inconsistent readiness observation")
            for key in ("local", "reference"):
                obs = sample[key]
                check(chain.cert_head(obs["certificate"])["Epoch"] == obs["f3"]
                      and obs["certificate"]["GPBFTInstance"] == obs["instance"],
                      "Inconsistent F3 progress")
        verify_proof(samples[-1]["anchor"], samples[-1]["proof"])


def verify_archive(path, remote_hash, pin, partial=False):
    check(digest(path) == remote_hash.lower(), "Remote hash mismatch")
    with ZipFile(path) as z, tempfile.TemporaryDirectory() as tmp:
        check(z.testzip() is None, "Corrupt evidence")
        report = json.loads(z.read("metrics.json"))
        names = {"summary.md", "metrics.json", "redacted-events.jsonl"}
        check(z.read("summary.md").decode() == summary(report), "Summary mismatch")
        check(report["source_sha256"] == source_hashes(), "Local sources differ")
        for name, expected in report["source_sha256"].items():
            names.add("scripts/" + name)
            check(hashlib.sha256(z.read("scripts/" + name)).hexdigest() == expected, "Wrong script")
        if "public_key_sha256" in report:
            names.add("publisher.pem")
            public = Path(tmp) / "publisher.pem"
            public.write_bytes(z.read("publisher.pem"))
            check(pin == report["public_key_sha256"] == digest(public), "Key pin mismatch")
            records = [report.get("mirror")] + [r.get("manifest") for r in report["exports"]]
            for record in filter(None, records):
                prefix = "manifests/" + record["sha256"] + "/"
                manifest = Path(tmp) / "manifest.json"
                sig = Path(tmp) / "manifest.sig"
                for member in (manifest, sig):
                    names.add(prefix + member.name)
                    member.write_bytes(z.read(prefix + member.name))
                verify_signature(public, pin, manifest, sig)
                check(record == json.loads(manifest.read_bytes()) and
                      record["publisher_sha256"] == pin, "Untrusted manifest")
        check(sorted(z.namelist()) == sorted(names), "Extra or missing evidence members")
        events = [json.loads(line) for line in z.read("redacted-events.jsonl").splitlines()]
        if not partial:
            verify_records(report, events)
        return report["status"]
