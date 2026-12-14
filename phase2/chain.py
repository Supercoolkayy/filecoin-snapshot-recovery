"""One external F3 checkpoint, four local RPC comparisons. Only read methods."""
from __future__ import annotations

import json
import time
import urllib.request
from urllib.parse import urlsplit

from snapshot import Blocked, GENESIS_SECONDS, check, open_url

PUBLIC_RPC = "https://api.calibration.node.glif.io/rpc/v1"
GENESIS = "bafy2bzacecyaggy24wol5ruvs6qm73gjibs2l2iyhcqmvi7r7a4ph7zx3yqd4"


class Unavailable(Exception):
    """Local daemon or RPC method is unavailable."""


class Rpc:
    def __init__(self, url):
        parts = urlsplit(url)
        local = parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")
        check((local or parts.scheme == "https") and parts.hostname and not parts.username
              and not parts.password and not parts.fragment and not parts.query,
              "Use a credential-free HTTPS reference or loopback HTTP RPC")
        self.url = url
        self.host = parts.hostname
        self.local = local

    def __call__(self, method, *params):
        payload = dict(jsonrpc="2.0", id=1, method="Filecoin." + method, params=params)
        req = urllib.request.Request(self.url, json.dumps(payload).encode(),
                                     {"Content-Type": "application/json"})
        try:
            timeout = 240 if method == "StateCompute" else 15
            with open_url(req, timeout) as response:
                data = json.load(response)
        except (ValueError, OSError) as exc:
            raise Unavailable(f"{self.host} {method}: {type(exc).__name__}") from exc
        if data.get("error") or data.get("result") is None or data.get("id") != 1:
            # Do not include tokens, arbitrary server text or full URLs in reports.
            error = data.get("error") or {}
            raise Unavailable(f"{self.host} {method} RPC error {error.get('code', 'no result')}")
        return data["result"]


def cid(entry):
    value = entry["/"]
    check(isinstance(value, str) and value.startswith("bafy") and len(value) > 12, "Bad CID")
    return value


def key(entries):
    check(isinstance(entries, list) and entries, "Missing ordered tipset CIDs")
    ids = [cid(v) for v in entries]
    check(len(ids) == len(set(ids)), "Repeated tipset CID")
    return ids


def calibration(rpc):
    genesis = rpc("ChainGetGenesis")
    check(genesis["Height"] == 0 and key(genesis["Cids"]) == [GENESIS], "Wrong genesis")
    check(rpc("StateNetworkName") == "calibrationnet", "Wrong network name")


def cert_head(cert):
    check(cert.get("Signature") and cert.get("Signers") and cert.get("ECChain")
          and isinstance(cert.get("GPBFTInstance"), int), "F3 certificate missing fields")
    head = cert["ECChain"][-1]
    key(head["Key"])
    check(isinstance(head["Epoch"], int), "Invalid F3 epoch")
    return head


def summary(ts):
    blocks, height, ids = ts["Blocks"], ts["Height"], key(ts["Cids"])
    check(len(blocks) == len(ids) and height > 0, "Invalid tipset")
    first = blocks[0]
    parents, root = key(first["Parents"]), cid(first["ParentStateRoot"])
    for b in blocks:
        check(b["Height"] == height and b["Timestamp"] == GENESIS_SECONDS + height * 30,
              "Invalid Calibration height or timestamp")
        check(parents == key(b["Parents"]) and root == cid(b["ParentStateRoot"]),
              "Blocks disagree on parent state")
    return {"height": height, "cids": ids, "parents": parents, "parent_state_root": root}


def checkpoint(reference, fresh_height, now=None):
    """Fix the direct parent K and its certified child before starting the clocks."""
    calibration(reference)
    cert = reference("F3GetLatestCertificate")
    mark = cert_head(cert)
    header = reference("ChainGetTipSet", mark["Key"])
    child = summary(header)
    check(child["height"] == mark["Epoch"] and child["cids"] == key(mark["Key"]),
          "Reference F3 certificate does not match the tipset")
    parent_keys = header["Blocks"][0]["Parents"]
    parent = summary(reference("ChainGetTipSet", parent_keys))
    check(parent["cids"] == child["parents"] and fresh_height < parent["height"] < child["height"],
          "Need a final checkpoint after the fresh snapshot. Check F3 and retry.")
    wall_epoch = int(((time.time() if now is None else now) - GENESIS_SECONDS) // 30)
    check(0 <= wall_epoch - child["height"] <= 120, "Reference F3 checkpoint stale or clock skew")
    check(0 < wall_epoch - fresh_height <= 480, "Fresh snapshot is over four hours old or in future")
    # Cross-check the certificate against the reference's best chain.
    head = reference("ChainHead")
    check(head["Height"] >= child["height"], "Reference head behind F3")
    check(summary(reference("ChainGetTipSetByHeight", child["height"], head["Cids"])) == child,
          "Reference chain disagrees with F3")
    return dict(parent=parent, child=child, cert=cert, reference_head=head["Height"],
                wall_epoch=wall_epoch, genesis=GENESIS)


def confirm(local, anchor, head, cert):
    """Require the pinned state on both the local head's chain and the finalized chain."""
    parent, child = anchor["parent"], anchor["child"]
    mark = cert_head(cert)
    h = child["height"]
    check(mark["Epoch"] >= h and head["Height"] >= h, "Node is still catching up")
    check(cert["GPBFTInstance"] >= anchor["cert"]["GPBFTInstance"], "Stale F3 instance")
    tip = local("ChainGetTipSet", mark["Key"])
    check(tip["Height"] == mark["Epoch"] and key(tip["Cids"]) == key(mark["Key"]),
          "Local F3 tipset mismatch")
    for start in (head["Cids"], mark["Key"]):
        seen = local("ChainGetTipSetByHeight", h, start)
        check(summary(seen) == child, "Child is missing from the local canonical or F3 chain")
    keys = seen["Blocks"][0]["Parents"]
    check(summary(local("ChainGetTipSet", keys)) == parent, "Parent checkpoint mismatch")
    computed = local("StateCompute", parent["height"], [], keys)
    root = cid(computed["Root"])
    check(root == child["parent_state_root"], "Computed state root does not match the child's header")
    return {"height": parent["height"], "cids": parent["cids"], "computed_root": root,
            "child_cids": child["cids"], "head_height": head["Height"],
            "f3_height": mark["Epoch"], "certificate": cert}
