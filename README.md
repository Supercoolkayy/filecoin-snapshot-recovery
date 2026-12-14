# Filecoin snapshot recovery on Calibration

**Dapps over Apps · December 13–14, 2026**

When a Filecoin node restores an older snapshot, it still has to catch up with the network. If a mirror can only serve yesterday’s file, how much recovery time could a fresh snapshot save?

On the Calibration testnet, we started Forest from a ChainSafe snapshot and blocked the pilot account’s access to the archive on our host. Forest kept syncing with peers. Over 24 hours and 23 minutes we generated 12 snapshots, validated each one and published it with a signed manifest to a private server. We stopped the producer, then restored Lotus and Forest once from the frozen mirror and once from the newest snapshot.

| Time from import to live readiness | Frozen mirror | New snapshot | Time saved |
| --- | ---: | ---: | ---: |
| Lotus | 44m 53s | 9m 31s | 35m 23s (78.81%) |
| Forest | 31m 04s | 4m 11s | 26m 53s (86.53%) |

Both files were on disk and verified before timing began. The newer file was 3,019 epochs (25h 09m 30s) ahead. We calculated savings before rounding. Each of the four restores passed the same fixed checkpoint, then reached live readiness. That required three consecutive samples about 30 seconds apart, a head within five epochs of the reference, advancing finality and a matching local state computation.

**How close was the schedule?** All 12 exports hit their target heights, 240 epochs apart. Six of the 11 intervals between completed exports and five between signed publications exceeded two hours. The longest publication interval was 2h 03m 32s.

This was a single-host experiment with one trial per input and client. It measures the benefit of a fresher file in these conditions. A mirror with an equally fresh file could offer the same benefit. We did not test or deploy a mainnet service.

## Check the evidence offline

From the repository root, use Python 3.11 or later and OpenSSL 3 on your PATH.

```sh
python3 -B verify.py
```

On Windows, use `python -B verify.py` with OpenSSL 3 available, or run the command in WSL. The command reads the files here and invokes OpenSSL locally. It needs no Filecoin node, cloud account, private evidence archive or network connection.

A successful check prints the number of signed manifests, cadence, probe totals and savings for each client. A mismatch exits with a nonzero status.

- [Read the experiment and exact times](METHOD.md).
- [Inspect the recorded checkpoint, client versions and timings](calibration/results.json).
- [Compare the frozen manifest](calibration/manifests/d7e01c3b88b65e94f2024e76a944af0e23aebc91dafd2534f561146d15cd643d/manifest.json) with [the last export](calibration/manifests/285e8ded5bbb4d483934663c556df365206134f3f2a1bb59d3cc4cc4373da937/manifest.json).
- [See how we exported and validated snapshots](phase2/producer.py), [published them](phase2/origin.py) and [timed recovery](phase2/recovery.py).

## What the check establishes

OpenSSL verifies 13 Ed25519 signatures, one for the mirror manifest and one for each new manifest. Each manifest includes a snapshot’s SHA-256 digest. The checker compares the executed scripts and public records with their recorded hashes, checks the recorded state roots and finality observations for consistency, and recalculates the savings. Only the manifests carry the publisher’s signature. The team recorded the timings and probes.

The offline check cannot replay the chain, authenticate the team’s identity, inspect snapshot payloads or independently verify Filecoin Fast Finality (F3) signatures. Our host-local block says nothing about ChainSafe’s uptime. Public download speeds, provider diversity, sustained availability and operator demand remain untested.

## Tests

```sh
python3 -B -m unittest -v test_verify
python3 -B -m unittest discover -v -s phase2 -p test_pilot.py
```

The eight verifier tests use temporary copies of the public evidence. The 23 pilot tests use generated fixtures and a loopback HTTP server. On Windows, substitute `python` for `python3`. Reviewing this run requires no live setup scripts. Those scripts change system accounts and networking on a dedicated Linux host.

The project code is available under the [Apache License 2.0](LICENSE).
