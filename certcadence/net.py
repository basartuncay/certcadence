"""Network: crt.sh (Certificate Transparency) and the live TLS certificate. Nothing else is contacted."""
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import __version__

CRT_URL = "https://crt.sh/?q={}&output=json"
MIN_GAP = 3.0  # seconds between crt.sh requests (be polite: it is a free community service)
CACHE_TTL = 24 * 3600
MAX_BYTES = 32 * 1024 * 1024
_last = [0.0]
DEADLINE = 30.0  # seconds per domain for the live check: DNS + all addresses + TLS handshake
MAX_ADDRS = 4  # addresses tried per domain
NAT64 = ipaddress.ip_network("64:ff9b::/96")
GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
# Explicit, so the check does not depend on the Python version's ipaddress tables (3.9 misses some).
REFUSED = [ipaddress.ip_network(n) for n in (
    "192.0.0.0/24",  # IETF protocol assignments (3.9 only marks parts of it private)
    "2001::/32",  # Teredo: embeds an IPv4 address
    "2001:db8::/32", "3fff::/20",  # documentation
    "2002::/16",  # 6to4: embeds an IPv4 address that may be private
    "64:ff9b:1::/48",  # local-use NAT64
)]


class CTUnavailable(Exception):
    pass


def cache_dir():
    return os.path.join(os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "certcadence")


class _CrtShRedirectsOnly(urllib.request.HTTPRedirectHandler):
    """A redirect off crt.sh could point at internal hosts (e.g. 169.254.169.254 on CI): refuse it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        if u.scheme != "https" or u.hostname != "crt.sh" or u.port not in (None, 443):
            raise urllib.error.HTTPError(newurl, code, f"refused redirect to {newurl}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_CrtShRedirectsOnly)


def fetch_ct(domain, current_only=False, retries=3, timeout=60, sleep=time.sleep, opener=_OPENER.open):
    """crt.sh JSON rows for an already-normalized domain. Raises CTUnavailable after retries."""
    key = domain + ("&exclude=expired" if current_only else "")
    path = os.path.join(cache_dir(), hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")
    try:
        with open(path) as f:
            cached = json.load(f)
        if time.time() - cached["fetched"] < CACHE_TTL and isinstance(cached["entries"], list):
            return cached["entries"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    url = CRT_URL.format(urllib.parse.quote(domain, safe="")) + ("&exclude=expired" if current_only else "")
    req = urllib.request.Request(url, headers={"User-Agent": f"certcadence/{__version__}", "Accept": "application/json"})
    err = "no attempt"
    for attempt in range(retries):
        wait = _last[0] + MIN_GAP - time.monotonic()
        if wait > 0:
            sleep(wait)
        _last[0] = time.monotonic()
        try:
            with opener(req, timeout=timeout) as resp:
                body = resp.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise CTUnavailable("crt.sh response too large (very many certificates); using the live certificate only")
            entries = json.loads(body or b"[]")
            if not isinstance(entries, list):
                raise ValueError("unexpected JSON shape")
            _write_cache(path, entries)
            return entries
        except urllib.error.HTTPError as e:
            err = f"crt.sh HTTP {e.code}"
            if e.code < 500 and e.code != 429:
                break
        except (OSError, ValueError, RecursionError) as e:  # URLError, timeouts, resets, non-JSON or too deeply nested
            err = f"crt.sh unavailable: {e}"
        if attempt < retries - 1:
            sleep(MIN_GAP * 2 ** (attempt + 1))
    raise CTUnavailable(err)


def _write_cache(path, entries):
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"fetched": time.time(), "entries": entries}, f)
        os.replace(tmp, path)
    except OSError:
        pass  # caching is best effort


def _when(s):
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(s), timezone.utc)


def is_public(ip):
    """True only for a global IPv4 address or a global unicast IPv6 address (2000::/3)."""
    if ip.version == 6 and ip in NAT64:  # 64:ff9b::/96 embeds an IPv4 address that may be private
        ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.is_multicast or any(ip in n for n in REFUSED if n.version == ip.version):
        return False
    return ip.is_global and (ip.version == 4 or ip in GLOBAL_UNICAST)


def _resolve(domain, port, timeout):
    """getaddrinfo has no timeout of its own: run it in a thread and stop waiting after timeout seconds."""
    box = []

    def run():
        try:
            box.append(socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM))
        except OSError as e:
            box.append(e)

    # shortcut: a hung lookup leaves this daemon thread blocked until the system resolver gives up; fine for a CLI.
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(timeout)
    if not box:
        raise TimeoutError(f"no answer within {timeout:g} s")
    if isinstance(box[0], OSError):
        raise box[0]
    return box[0]


def fetch_live(domain, allow_private=False, timeout=10, port=443):
    """The certificate the host serves now. Connects only to addresses we vetted (no DNS rebinding).

    One deadline (DEADLINE seconds) covers DNS, every address tried and the TLS handshake.
    """
    end = time.monotonic() + DEADLINE

    def left():
        t = end - time.monotonic()
        if t <= 0:
            raise TimeoutError(f"deadline of {DEADLINE:g} s per domain reached")
        return min(t, timeout)

    try:
        infos = _resolve(domain, port, DEADLINE)
    except OSError as e:
        return {"error": f"DNS lookup failed: {e}"}
    if not allow_private:
        for info in infos:
            addr = info[4][0].split("%")[0]
            if not is_public(ipaddress.ip_address(addr)):
                return {"error": f"refused: resolves to non-public address {addr} (use --allow-private)"}
    ctx = ssl.create_default_context()
    err = None
    for family, _, _, _, sockaddr in infos[:MAX_ADDRS]:
        try:
            left()
            with socket.socket(family, socket.SOCK_STREAM) as s:
                s.settimeout(left())
                s.connect(sockaddr)
                s.settimeout(left())
                # CPython bounds the whole handshake by the socket timeout, not each read.
                with ctx.wrap_socket(s, server_hostname=domain) as t:
                    c = t.getpeercert()
            issuer = dict(x[0] for x in c.get("issuer", ()))
            return {"issuer": issuer.get("organizationName") or issuer.get("commonName", "unknown"),
                    "not_before": _when(c["notBefore"]), "not_after": _when(c["notAfter"]),
                    "serial": c.get("serialNumber", "")}
        except ssl.SSLCertVerificationError as e:
            return {"error": f"TLS verification failed: {e.verify_message}"}
        except (OSError, KeyError, ValueError) as e:
            err = e
    return {"error": f"TLS connect failed: {err}"}
