"""Run fresh Calibration clients, one at a time, with no existing wallet or repo."""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from chain import Rpc, Unavailable, calibration, cert_head, confirm
from snapshot import Blocked, GENESIS_SECONDS, GIB, check, digest

clock = time.monotonic
POLL_SECONDS = 5


def isolated_env(home, params):
    # In particular, don't pass through LOTUS_PATH, FULLNODE_API_INFO or FOREST_*.
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LD_LIBRARY_PATH", "SSL_CERT_FILE")
           if k in os.environ}
    env.update(HOME=str(home), XDG_DATA_HOME=str(home / "data"),
               XDG_CONFIG_HOME=str(home / "config"), XDG_CACHE_HOME=str(home / "cache"),
               FIL_PROOFS_PARAMETER_CACHE=str(params), NO_COLOR="1", RUST_LOG="info")
    return env


def tools():
    versions = {}
    for name, var in [("lotus", "LOTUS_BIN"), ("forest", "FOREST_BIN")]:
        path = shutil.which(os.environ.get(var, name))
        check(path, f"Missing {name}. Set {var} to its executable path.")
        exe = str(Path(path).resolve())
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            env = isolated_env(home, home / "params")
            def inspect(*args):
                return subprocess.check_output([exe, *args], env=env, cwd=home, timeout=30,
                                               stderr=subprocess.STDOUT, text=True).strip()
            version = inspect("--version")
            if name == "lotus":
                check("+calibnet" in version.lower(), "Need a Lotus +calibnet build, see README")
                help_text = inspect("daemon", "--help")
                inspect("fetch-params", "--help")
            else:
                help_text = inspect("--help")
            flags = (["--api"] if name == "lotus" else
                     ["--import-mode", "--chain", "--rpc-address", "--encrypt-keystore",
                      "--config", "--no-healthcheck", "--no-metrics"])
            for flag in flags + ["--import-snapshot", "--halt-after-import"]:
                check(flag in help_text, f"{name} lacks {flag}. Check the chosen version.")
        versions[name] = {"exe": exe, "version": version, "sha256": digest(Path(exe))}
    return versions


def commands(client, exe, home, source, port):
    if client == "lotus":
        common = [exe, "--repo", str(home / "lotus"), "--interactive=false",
                  "daemon", "--api", str(port)]
        mode = []
    else:
        config = home / "config.toml"
        config.write_text("[client]\ndata_dir = " + json.dumps(str(home / "forest"),
                                                               ensure_ascii=False) + "\n")
        common = [exe, "--config", str(config), "--chain", "calibnet",
                  "--encrypt-keystore=false", "--rpc-address", f"127.0.0.1:{port}",
                  "--no-healthcheck", "--no-metrics"]
        mode = ["--import-mode", "copy"]
    return common + mode + ["--import-snapshot", str(source), "--halt-after-import"], common


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def child_process(cmd, env, home, log):
    with log.open("ab") as out:
        proc = subprocess.Popen(cmd, cwd=home, env=env, start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            if proc.poll() is None:
                for sig, wait in ((signal.SIGINT, 25), (signal.SIGTERM, 10), (signal.SIGKILL, 10)):
                    try:
                        os.killpg(proc.pid, sig)
                        proc.wait(timeout=wait)
                        break
                    except ProcessLookupError:
                        break
                    except subprocess.TimeoutExpired:
                        continue
                proc.wait(timeout=10)


def check_time(proc, deadline, home, stage):
    check(proc.poll() is None, f"{stage} exited with code {proc.returncode}. See local log.")
    check(clock() < deadline, f"Timeout during {stage}")
    check(shutil.disk_usage(home).free > 8 * GIB, "Stopped to retain disk headroom")


def checked_process(cmd, env, home, log, deadline):
    with child_process(cmd, env, home, log) as proc:
        while proc.poll() is None:
            check(clock() < deadline, f"Timed out. See {log.name}")
            check(shutil.disk_usage(home).free > 8 * GIB, "Stopped to retain disk headroom")
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
        check(proc.returncode == 0, f"Failed with code {proc.returncode}. See {log.name}")


def warm_params(root, binaries, log):
    params = root / "proofs"
    params.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root, prefix="warm-") as temp:
        home = Path(temp)
        checked_process([binaries["lotus"]["exe"], "fetch-params", "0"],
                        isolated_env(home, params), home, log, clock() + 1800)


def wait_for_state(proc, local, anchor, home, start, deadline, row):
    verified_network = False
    want = anchor["child"]["height"]
    last_message = 0
    while True:
        check_time(proc, deadline, home, "catch-up")
        try:
            head = local("ChainHead")
            if not verified_network:
                calibration(local)
                verified_network = True
                row["first_rpc_s"] = round(clock() - start, 3)
                row["first_head"] = head["Height"]
                check(head["Height"] >= row["snapshot_height"] - 2,
                      "Client started below its input height. Inspect the import log.")
            row["last_head"] = head["Height"]
            status = f"head {head['Height']}, target {want}"
            if head["Height"] >= want:
                row.setdefault("head_reached_s", round(clock() - start, 3))
                cert = local("F3GetLatestCertificate")
                mark = cert_head(cert)
                row["last_f3"] = mark["Epoch"]
                status += f", F3 {mark['Epoch']}"
                if mark["Epoch"] >= want:
                    row.setdefault("f3_reached_s", round(clock() - start, 3))
                    proof = confirm(local, anchor, head, cert)
                    check_time(proc, deadline, home, "verification")
                    row["proof"] = proof
                    row["verified_s"] = round(clock() - start, 3)
                    row["after_import_s"] = round(row["verified_s"] - row["import_s"], 3)
                    return
        except Unavailable as exc:
            status = str(exc)
            row["last_rpc_issue"] = status
            row["rpc_retries"] = row.get("rpc_retries", 0) + 1
            if "RPC error -32601" in status:
                raise Blocked("Required RPC method unavailable: " + status) from exc
        if clock() - last_message >= 30:
            print(f"  {clock()-start:.0f}s | {status}", flush=True)
            last_message = clock()
        time.sleep(POLL_SECONDS)


def restore(client, exe, root, snapshot, anchor, row, log, timeout):
    with tempfile.TemporaryDirectory(prefix="trial-", dir=root) as temp:
        home = Path(temp)
        port = free_port()
        env = isolated_env(home, root / "proofs")
        importing, running = commands(client, exe, home, snapshot, port)
        local = Rpc(f"http://127.0.0.1:{port}/rpc/v1")
        row["epoch_at_start"] = int((time.time() - GENESIS_SECONDS) // 30)
        start = clock()
        deadline = start + timeout
        try:
            checked_process(importing, env, home, log, deadline)
            row["import_s"] = round(clock() - start, 3)
            print(f"  Imported in {row['import_s']:.1f}s. Starting peer sync.", flush=True)
            with child_process(running, env, home, log) as proc:
                wait_for_state(proc, local, anchor, home, start, deadline, row)
            row["status"] = "VERIFIED"
        finally:
            row["elapsed_including_shutdown_s"] = round(clock() - start, 3)
