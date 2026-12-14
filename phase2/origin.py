"""Loopback-only content-addressed publication with pinned Ed25519 signatures."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from protocol import utc
from snapshot import Blocked, check, digest, open_url, verify_file

OBJECT = re.compile(r"/([a-f0-9]{64})/(manifest\.json|manifest\.sig|snapshot\.forest\.car\.zst)")
BODY = "snapshot.forest.car.zst"


def openssl(*args):
    result = subprocess.run(["openssl", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=15, check=False)
    check(result.returncode == 0, "Ed25519 operation failed or bad signature")


def verify_signature(public, pin, manifest, signature):
    check(digest(public) == pin, "Publisher key changed")
    openssl("pkeyutl", "-verify", "-pubin", "-inkey", public, "-rawin",
            "-in", manifest, "-sigfile", signature)


def metadata(text, cids):
    """Parse Forest v0.40.0 archive metadata, which decodes the actual F3 header."""
    def value(name):
        matches = re.findall(r"^" + re.escape(name) + r":[ \t]*(\S+)[ \t]*$", text, re.M)
        check(len(matches) == 1, "Expected one " + name)
        return matches[0]

    check(value("Snapshot version") == "2", "Expected a V2 archive")
    heads = re.search(r"^Head Tipset:\s*(.*?)^F3 data:", text, re.S | re.M)
    check(heads and heads[1].split() == cids, "Archive has different ordered head CIDs")
    data = value("F3 data")
    check(re.fullmatch(r"b[a-z2-7]{30,}", data), "Missing F3 data CID")
    first = int(value("F3 snapshot first instance"))
    last = int(value("F3 snapshot last instance"))
    check(0 <= first <= last and last > 0, "Invalid F3 header")
    return dict(version=2, f3_data=data, f3_version=int(value("F3 snapshot version")),
                first_instance=first, last_instance=last, head=cids)


class Origin:
    def __init__(self, root):
        self.base = root / "origin"
        self.base.mkdir()
        self.secret = root / "private" / "signing.pem"
        self.public = root / "publisher.pem"
        openssl("genpkey", "-algorithm", "ED25519", "-out", self.secret)
        openssl("pkey", "-in", self.secret, "-pubout", "-out", self.public)
        self.pin = digest(self.public)
        self.latest = self.base / "latest"

    def publish(self, source, info):
        verify_file(source, info)
        identifier = info["sha256"]
        target = self.base / identifier
        check(not target.exists(), "Object replay")
        if self.latest.exists():
            prev = self.base / self.latest.read_text() / "manifest.json"
            check(info["height"] > json.loads(prev.read_bytes())["height"], "Height rollback")
        with tempfile.TemporaryDirectory(dir=self.base) as temp:
            stage = Path(temp) / "object"
            stage.mkdir()
            body = stage / BODY
            # Inputs are private, single-owner staging files on the same filesystem.
            if os.name == "nt":
                # Restricted Windows test directories can prohibit hard links.
                shutil.copyfile(source, body)
                verify_file(body, info)
            else:
                os.link(source, body)
            manifest = stage / "manifest.json"
            signature = stage / "manifest.sig"
            record = dict(info, publisher_sha256=self.pin, path=f"/{identifier}/{BODY}",
                          signed_at=utc(), network="calibrationnet")
            manifest.write_bytes(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())
            openssl("pkeyutl", "-sign", "-inkey", self.secret, "-rawin", "-in", manifest,
                    "-out", signature)
            verify_signature(self.public, self.pin, manifest, signature)
            if os.name == "posix":
                for item in stage.iterdir():
                    item.chmod(0o444)
            stage.rename(target)
            # Linux needs write access to change '..' during the move.
            if os.name == "posix":
                target.chmod(0o555)
            pointer = Path(temp) / "current"
            pointer.write_text(identifier)
            pointer.replace(self.latest)
        return record

    def drill(self, source, info, destination):
        before = self.latest.read_text()
        shutil.copyfile(source, destination)
        with destination.open("r+b") as file:
            file.seek(info["size"] // 2)
            byte = file.read(1)[0]
            file.seek(-1, 1)
            file.write(bytes([byte ^ 1]))
        try:
            self.publish(destination, info)
        except Blocked as err:
            check(str(err).startswith("SHA-256 mismatch"), "Unexpected quarantine reason")
        else:
            raise Blocked("Damaged copy passed publication gate")
        check(self.latest.read_text() == before, "Previous publication displaced")
        prior = self.base / before
        verify_signature(self.public, self.pin, prior / "manifest.json", prior / "manifest.sig")
        verify_file(prior / BODY, json.loads((prior / "manifest.json").read_bytes()))
        return dict(at=utc(), original=info["sha256"], quarantined=digest(destination),
                    before=before, after=self.latest.read_text(), reason="SHA-256 mismatch")

    @contextmanager
    def serving(self):
        base = self.base

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                match = OBJECT.fullmatch(self.path)
                if not match:
                    self.send_error(404)
                    return
                path = base.joinpath(*match.groups())
                if not path.is_file() or path.is_symlink():
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(path.stat().st_size))
                self.end_headers()
                with path.open("rb") as stream:
                    shutil.copyfileobj(stream, self.wfile, 1024 * 1024)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield f"http://127.0.0.1:{server.server_port}"
            finally:
                server.shutdown()
                thread.join()

    def retrieve(self, url, record, folder):
        identifier = record["sha256"]
        check(re.fullmatch("[a-f0-9]{64}", identifier), "Bad object key")
        folder.mkdir()
        start = time.monotonic()
        for name in ("manifest.json", "manifest.sig", BODY):
            with open_url(f"{url}/{identifier}/{name}", timeout=180) as src:
                with (folder / name).open("xb") as out:
                    shutil.copyfileobj(src, out, 4 << 20)
            if name == "manifest.sig":
                verify_signature(self.public, self.pin, folder / "manifest.json", folder / name)
                check(json.loads((folder / "manifest.json").read_bytes()) == record,
                      "Manifest mismatch or stale signed object")
        fetched = time.monotonic()
        verify_file(folder / BODY, record)
        return {"at": utc(), "id": identifier, "retrieval_s": round(fetched - start, 6),
                "sha256_s": round(time.monotonic() - fetched, 6)}
