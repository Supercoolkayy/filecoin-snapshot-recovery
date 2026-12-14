"""Select and verify two base snapshot files. No node, credentials, or upload."""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

ARCHIVE = "https://forest-archive.chainsafe.dev"
LIST = ARCHIVE + "/list/calibnet/latest?format=json&limit=16"
PREFIX = ARCHIVE + "/archive/snapshot-v2/calibnet/latest-v2/"
NAME = re.compile(r"forest_snapshot_calibnet_\d{4}-\d\d-\d\d_height_(\d+)\.forest\.car\.zst")
GIB = 1 << 30
DAY = 2880
GENESIS_SECONDS = 1667326380


class Blocked(Exception):
    """A prerequisite or observation cannot be trusted."""


def check(ok, message):
    if not ok:
        raise Blocked(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise Blocked("Unexpected HTTP redirect. Check the official archive and RPC URLs.")


def open_url(request, timeout=20):
    # No automatic proxies for local RPC and no cross-origin redirects.
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    client.addheaders = [("User-Agent", "Filecoin-Recovery-Test/1.0")]
    return client.open(request, timeout=timeout)


def read_small(url, limit=1 << 20):
    with open_url(url) as response:
        blob = response.read(limit + 1)
    check(len(blob) <= limit, "Oversized metadata response")
    return blob.decode("utf-8")


def choose(listing):
    rows = {}
    for item in listing["items"]:
        url = item["url"]
        name = url.removeprefix(PREFIX)
        match = NAME.fullmatch(name)
        check(url.startswith(PREFIX) and match, "Unexpected Calibration V2 snapshot path")
        check(item["sha256url"] == url + ".sha256sum", "Invalid checksum link")
        height = int(match[1])
        check(height not in rows, "Duplicate height")
        check(type(item["size"]) is int and 0 < item["size"] < 32 * GIB, "Check file sizes")
        stamp = datetime.fromisoformat(item["uploaded"].replace("Z", "+00:00"))
        check(stamp.tzinfo is not None, "Upload time has no zone")
        rows[height] = dict(name=name, url=url, height=height, size=item["size"],
                            uploaded=item["uploaded"])
    check(rows, "Empty snapshot listing")
    high = max(rows)
    check(high - DAY in rows, "Missing exact day-old control. Refusing a different age.")
    return {"fresh": rows[high], "old": rows[high - DAY]}


def published_digest(line, name):
    parts = line.strip().split()
    check(len(parts) in (1, 2) and re.fullmatch("[a-fA-F0-9]{64}", parts[0]),
          "Invalid published SHA-256")
    if len(parts) == 2:
        check(parts[1].lstrip("*") == name, "Checksum names a different snapshot")
    return parts[0].lower()


def live_pair():
    pair = choose(json.loads(read_small(LIST)))
    for info in pair.values():
        info["sha256"] = published_digest(read_small(info["url"] + ".sha256sum", 2048),
                                           info["name"])
    return pair


def digest(path):
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(4 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_file(path, info):
    check(path.stat().st_size == info["size"], "Size mismatch for " + path.name)
    check(digest(path) == info["sha256"], "SHA-256 mismatch for " + path.name)


def download(folder: Path, info):
    """Cache only verified objects. Never append a full response to a partial file."""
    target = folder / info["name"]
    part = target.with_name(target.name + ".part")
    for path in (target, part):
        check(not path.is_symlink(), "Cache contains an unexpected symlink")
    tic = time.monotonic()
    if target.exists():
        verify_file(target, info)
        return {"cached": True, "seconds_including_check": time.monotonic() - tic}
    size = info["size"]
    for trial in range(4):
        offset = part.stat().st_size if part.exists() else 0
        check(offset <= size, "Oversized partial file")
        if offset == size:
            break
        req = urllib.request.Request(info["url"], headers={"Accept-Encoding": "identity"})
        if offset:
            req.add_header("Range", f"bytes={offset}-")
        try:
            with open_url(req, 90) as response:
                if offset:
                    expect = f"bytes {offset}-{size-1}/{size}"
                    check(response.status == 206 and response.headers.get("Content-Range") == expect,
                          "Unsafe range response. Move aside only the .part file before retrying.")
                else:
                    check(response.status == 200, "Unexpected status for full download")
                check(int(response.headers.get("Content-Length", size - offset)) == size-offset,
                      "Unexpected response size")
                with part.open("ab" if offset else "xb") as stream:
                    done = offset
                    while chunk := response.read(4 << 20):
                        done += len(chunk)
                        check(done <= size, "Server exceeded advertised size")
                        stream.write(chunk)
                        if done // (512 << 20) > (done-len(chunk)) // (512 << 20):
                            print(f"  {done/1e9:.2f} / {size/1e9:.2f} GB", flush=True)
            if done == size:
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            if trial == 3:
                raise Blocked(f"Archive transfer interrupted: {exc}") from exc
        time.sleep(2 ** trial)
    verify_file(part, info)
    part.rename(target)
    return {"cached": False, "seconds_including_check": time.monotonic() - tic}
