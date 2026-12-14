"""Probe only the pilot host's own egress. No credentials, proxy or public changes."""
import errno
import http.client
import json
import os
import re
import socket
import subprocess
from urllib.parse import urljoin, urlsplit

from filter import addresses
from protocol import utc
from snapshot import ARCHIVE, LIST, check

LATEST = ARCHIVE + "/latest/calibnet/"
HELPER = "/usr/local/sbin/fil-phase2-filter"


def firewall(action, ips=None):
    result = subprocess.run(["sudo", "-n", HELPER, action], timeout=30,
                            text=True, input=json.dumps(ips), capture_output=True, check=True)
    return result.stdout


def probe(url, ip):
    parts = urlsplit(url)
    check(parts.scheme == "https" and parts.port in (None, 443) and parts.hostname
          and not parts.username and not parts.password, "Unexpected redirect destination")
    conn = http.client.HTTPSConnection(parts.hostname, timeout=12)
    # Pin a resolved address for this probe, preserving TLS SNI and hostname checks.
    conn._create_connection = lambda addr, timeout, source_address: socket.create_connection(
        (ip, 443), timeout, source_address)
    try:
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        conn.request("GET", path, headers={"User-Agent": "Filecoin-Recovery-Test/1.0",
                                         "Range": "bytes=0-0", "Connection": "close"})
        response = conn.getresponse()
        check(response.status in (200, 206, 301, 302, 303, 307, 308), "Invalid pre-block probe")
        if response.status < 300:
            check(response.read(1), "Empty pre-block response")
            return response.status, None
        location = response.getheader("Location")
        check(location, "Empty redirect")
        return response.status, urljoin(url, location)
    finally:
        conn.close()


def counters(text, tags):
    total = 0
    for line in text.splitlines():
        if any(f'comment "{tag}"' in line for tag in tags):
            match = re.search(r"counter packets (\d+) bytes (\d+)", line)
            check(match, "Missing firewall counter")
            total += int(match[1])
    return total


def fingerprint(text):
    return re.sub(r"counter packets \d+ bytes \d+| used [\d.]+ \w+", "", text)


class OutageFailure(Exception):
    """An outage failure must never be counted as a single missed export."""


class Outage:
    def __init__(self, log):
        self.log = log
        self.paths = {}
        self.rules = None

    def discover(self, snapshot_url):
        for entry in (LIST, LATEST, snapshot_url, snapshot_url + ".sha256sum"):
            url = entry
            for _ in range(8):
                if url in self.paths:
                    break
                parts = urlsplit(url)
                ips = addresses(parts.hostname)
                # The planned VM is IPv4-only. Retain and block AAAA records too.
                ip = next(addr for addr in ips if ":" not in addr)
                status, dest = probe(url, ip)
                self.paths[url] = ips
                self.log("probe_before", url=url.split("?")[0], ips=ips, status=status, ip=ip,
                         redirect=dest.split("?")[0] if dest else None)
                if not dest:
                    break
                url = dest
            else:
                raise ValueError("Too many redirects")

    def block(self):
        check(self.paths and not self.rules, "Invalid outage transition")
        primary = sorted({ip for group in self.paths.values() for ip in group})
        self.rules = firewall("block", primary)
        check(f"skuid {os.getuid()} jump locked" in self.rules
              and 'comment "primary"' in self.rules and 'comment "web"' in self.rules
              and 'comment "limit"' in self.rules, "Missing active egress restrictions")
        self.log("block", rules=self.rules, uid=os.getuid(), at_cutoff=utc())
        self.verify()

    def verify(self):
        try:
            self._verify()
        except Exception as exc:
            self.log("outage_failed", error=type(exc).__name__)
            raise OutageFailure("Could not demonstrate isolation") from exc

    def _verify(self):
        before = firewall("status")
        check(self.rules and fingerprint(before) == fingerprint(self.rules),
              "Egress rules changed")
        count = 0
        for url, original in self.paths.items():
            current = addresses(urlsplit(url).hostname)
            for ip in sorted(set(current + original)):
                if ":" in ip:
                    continue
                try:
                    probe(url, ip)
                except OSError as exc:
                    check(exc.errno in (errno.ECONNREFUSED, errno.EACCES, errno.EPERM),
                          "Inconclusive network failure")
                    self.log("probe_after", url=url.split("?")[0], ip=ip, errno=exc.errno)
                    count += 1
                else:
                    raise ValueError("Primary still reachable")
        after = firewall("status")
        tags = ("primary", "web")
        delta = counters(after, tags) - counters(before, tags)
        self.log("rules_checked", rules=after, probes=count, rejects=delta)
        check(delta >= count > 0 and counters(after, ("limit",)) == 0
              and fingerprint(after) == fingerprint(before), "Outage or egress cap inconclusive")
