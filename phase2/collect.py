"""Fetch one atomic capture via an authenticated, host-key-pinned OpenSSH alias."""
import argparse
import hashlib
import subprocess
import sys
import time
from pathlib import Path

from evidence import verify_archive
from snapshot import Blocked, check, digest

RUN = Path("/home/filpilot/run")


def send(root, output):
    # The open file is stable when the runner atomically replaces its current ZIP.
    body = (root / "phase2-evidence.zip").read_bytes()
    key = root / "publisher.pem"
    pin = digest(key) if key.exists() else "pending"
    output.write(f"{hashlib.sha256(body).hexdigest()} {pin}\n".encode("ascii"))
    output.write(body)


def receive(payload, folder):
    header, data = payload.split(b"\n", 1)
    sha, pin = header.decode("ascii").split()
    check(hashlib.sha256(data).hexdigest() == sha, "SSH transfer checksum mismatch")
    folder.mkdir(parents=True, exist_ok=True)
    trust = folder / "publisher.sha256"
    if trust.exists():
        check(trust.read_text().strip() == pin, "Publisher changed between captures")
    draft = folder / "incoming.partial"
    draft.write_bytes(data)
    status = verify_archive(draft, sha, pin, partial=True)
    if pin != "pending" and not trust.exists():
        with trust.open("x") as out:
            out.write(pin + "\n")
    name = folder / f"capture-{sha}.zip"
    if name.exists():
        check(digest(name) == sha, "Stored capture changed")
        draft.unlink()
    else:
        draft.rename(name)
    print(status, name.name, flush=True)
    if status == "COMPLETE":
        verify_archive(name, sha, pin)
        final = folder / "phase2-evidence.zip"
        if final.exists():
            check(digest(final) == sha, "Refusing to replace an earlier final result")
        else:
            with final.open("xb") as out:
                out.write(data)
        verify_archive(final, sha, pin)
        print("Final evidence verified", sha, flush=True)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("send")
    watch = commands.add_parser("watch")
    watch.add_argument("--config", type=Path, required=True, help="Dedicated SSH config with alias fil-phase2")
    watch.add_argument("--folder", type=Path, required=True, help="New local folder for this run")
    watch.add_argument("--expires", type=int, required=True)
    args = parser.parse_args()
    if args.action == "send":
        send(RUN, sys.stdout.buffer)
        return 0
    ssh = ["ssh", "-F", str(args.config.resolve()), "-T", "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15", "fil-phase2",
           "sudo -n -u filpilot /usr/bin/python3 -B /opt/fil-phase2/collect.py send"]
    while time.time() < args.expires:
        try:
            result = subprocess.run(ssh, timeout=60, capture_output=True, check=True)
            status = receive(result.stdout, args.folder)
            if status != "RUNNING":
                return 0 if status == "COMPLETE" else 1
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            print("Retrying SSH capture", type(exc).__name__, flush=True)
        time.sleep(min(180, max(0, args.expires - time.time())))
    raise Blocked("Remote expiry reached before final transfer")


if __name__ == "__main__":
    sys.exit(main())
