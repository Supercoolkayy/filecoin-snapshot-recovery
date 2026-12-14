# Recovery experiment

The comparison is between an aging file and a newer file during a simulated loss of access to the primary archive. It does not measure how often this situation occurs. A mirror supplied with equally fresh files could also give fast recovery.

## Setup

We used one 4-vCPU, 32 GiB VM with a 280 GiB disk. The producer and restores ran serially. Forest 0.40.0 and Lotus 1.39.2+calibnet ran against Calibration. The exact binary versions and hashes appear under `binaries` in [results.json](calibration/results.json). GLIF was the common reference for the completed run.

1. Validate the ChainSafe seed and keep the latest validated file at epoch 4,327,200 as the mirror. Let the Forest producer sync with peers.
2. Block access to the primary archive for the pilot account. At cutoff, the producer head was 4,327,339. The monitor recorded four successful requests before the block and 3,588 refused connections across 299 rounds afterward, including the restore period. Each round checked the listing, latest link, archive and checksum. [Probe records](calibration/probes.jsonl) identify these routes by numbers 1 through 4 in that order.
3. Export a V2 snapshot every 240 epochs from 4,327,579 through 4,330,219. Check the tipset against the reference, inspect F3 metadata, check links over 2,000 epochs and state roots over 60 epochs, then sign and publish the manifest. A deliberately damaged copy failed its checksum and entered quarantine. The last good file stayed available.
4. Publish the last file about 24h 22m 37s after cutoff. Stop the producer about 70 seconds later. Retrieve both files from the same loopback server and check their digests. Use a new home and chain database for each restore. Reuse verified proof parameters and actor bundles.
5. Time the two finish lines from the start of import. Compare each client with its own frozen run. The threshold for each comparison was at least 600 seconds and 20% saved.

Retrieval from the local server took 23.976 seconds for the mirror and 33.612 seconds for the new file, including manifest verification. Checking the snapshot hashes took another 33.978 and 33.065 seconds, respectively. These steps finished before the first restore. The original seed was already 139 epochs behind the producer at cutoff, explaining why the final height gap exceeds 24 hours.

## Two finish lines

**Fixed checkpoint.** All four restores’ recorded computations for epoch 4,330,264 agreed with the parent state root in the same F3-certified child at 4,330,265. The [live chain checks](phase2/chain.py) compared genesis, ordered tipset CIDs, canonical ancestry, certified ancestry and local `StateCompute` results.

```text
bafy2bzacebzz2ejrs2qh4cmvtlfaptktbraep2aaypjmlgavdrycx6veypark
```

**Live readiness.** The client kept running after the fixed check. For each of three consecutive samples 28–32 seconds apart, its head had to be within five epochs of GLIF. Both nodes had to agree on the ordered block identifiers of a shared finalized tipset within 30 epochs of the reference head. Both heads, finalized heights and F3 instance numbers had to advance from the first sample to the third. The [runner](phase2/protocol.py) then checked the local state computation against the latest shared child’s parent state root. Every sample in the four qualifying sequences was within one epoch of GLIF. Negative lag means the client was ahead of the reference.

All times below are cumulative seconds from import, in execution order.

| Client | Input | Import | Fixed checkpoint | Live readiness | Last three lags in epochs |
| --- | --- | ---: | ---: | ---: | --- |
| Lotus | Frozen | 350.302 | 2,557.742 | 2,693.473 | 0, −1, 0 |
| Lotus | Independent | 328.184 | 390.121 | 570.864 | −1, 0, −1 |
| Forest | Independent | 69.475 | 111.100 | 251.055 | 0, 0, −1 |
| Forest | Frozen | 62.731 | 1,699.084 | 1,864.321 | −1, 0, −1 |

| Client | Saved to checkpoint | Saved to live readiness |
| --- | ---: | ---: |
| Lotus | 2,167.621 s (84.75%) | 2,122.609 s (78.81%) |
| Forest | 1,587.984 s (93.46%) | 1,613.266 s (86.53%) |

The original scoring routine can mark a comparison as met if either client passes. The [public checker](verify.py) requires both clients to pass both comparisons for this run. The result is sensitive to the age of the mirror, available peers and the time each restore began. We have no repeat trials or confidence intervals.

## What went wrong

The first attempt ended before its first export. Filfox fell behind and an early scheduler check marked future slots as missed. We corrected the scheduler, used new client homes and restarted against GLIF. All 12 exports came from this second attempt. The full event log recorded 259 transient errors across 181 requests for the latest F3 certificate. The [reference client](phase2/protocol.py) retried only RPC error code 1, with at most eight attempts and a ten-second limit for accepting a response. The public probe extract covers archive access. It omits the reference error log.

## Provenance and scope

The [17 files in phase2](phase2) match the scripts, tests and baseline files in the completed capture. The public extract contains the fixed proofs, the final three observations for producer startup and each restore, selected export data and reduced probe records. [projection.py](projection.py) specifies the fields. The manifests, signatures and public key retain their original bytes. The private key, cloud identifiers, raw event stream, full capture and snapshot payloads are excluded.

| SHA-256 of | Digest |
| --- | --- |
| Pilot publisher public key file | `730a4c2b9163f0886033025943af020a94406cc2d6e5631443d6fbc7e8cf7dc9` |
| Private capture ZIP | `46e689c57dbbaf291183b2211933e57f757ca8bd64bf735cb145de083b39ca8e` |

A holder of the original capture can run `python3 -B verify.py --original /path/to/phase2-evidence.zip` to check it with the original verifier and reproduce the public extracts. Other reviewers can use the [offline check](README.md#check-the-evidence-offline). Hashes in the same repository detect accidental changes. An independently recorded key digest and Git commit provide stronger references.

## Running a new experiment

[setup.sh](phase2/setup.sh) was written for a fresh, disposable x86-64 Debian 13 VM. It installs packages, configures a service account, sudo and outbound firewall rules, and starts the experiment. The full run checks for at least four cores, 30 GiB of total memory and 225 GiB of free space. A separate cloud deletion deadline was in place. The script limits runtime but does not delete infrastructure.

The original code pins Calibration network version 29 and the recorded client builds. A later network upgrade, stale provider or changed archive can prevent a repeat. A new live run would produce different heights, keys and measurements. Keep those results separate from this historical capture.
