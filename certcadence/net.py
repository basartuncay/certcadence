"""Network: crt.sh and Cert Spotter (Certificate Transparency) and the live TLS certificate. Nothing else is contacted."""
import base64
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from . import __version__

# match== asks for the exact identity: without it crt.sh also returns every subdomain cert and, for large domains,
# cuts the list to its oldest rows, so the expired part of a short-lived series (90-day certs) went missing.
CRT_URL = "https://crt.sh/?q={}&match==&output=json"
CS_URL = ("https://api.certspotter.com/v1/issuances?domain={}&include_subdomains=false&match_wildcards=true"
          "&expand=dns_names&expand=issuer&expand=cert_der")
MAX_PAGES = 5  # Cert Spotter pages per domain (free tier: about 100 requests per hour)
MAX_RETRY_AFTER = 60  # seconds; a longer Retry-After on a 429 gives up instead of stalling the run
MIN_GAP = 3.0  # seconds between CT requests (be polite: free community services)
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


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect off the queried host could point at internal hosts (e.g. 169.254.169.254 on CI): refuse it.

    Only a redirect to https on the same host (default port) is followed.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        if u.scheme != "https" or u.hostname != urllib.parse.urlsplit(req.full_url).hostname or u.port not in (None, 443) \
                or u.username is not None:
            raise urllib.error.HTTPError(newurl, code, f"refused redirect to {newurl}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_SameHostRedirects)


def _cached(path):
    try:
        st = os.lstat(os.path.dirname(path))  # lstat: a symlinked cache directory is not followed
        if not stat.S_ISDIR(st.st_mode) or (hasattr(os, "getuid") and st.st_uid != os.getuid()):
            return None
        with open(path) as f:
            cached = json.load(f)
        if time.time() - cached["fetched"] < CACHE_TTL and isinstance(cached["entries"], list):
            return cached["entries"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return None


def _cache_path(key):
    return os.path.join(cache_dir(), hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")


def _get_json(url, name, retries, timeout, sleep, opener):
    """GET url, parse JSON (response size capped). Retries 5xx/429/network errors; a 429's Retry-After is honored."""
    req = urllib.request.Request(url, headers={"User-Agent": f"certcadence/{__version__}", "Accept": "application/json"})
    err = "no attempt"
    for attempt in range(retries):
        wait = _last[0] + MIN_GAP - time.monotonic()
        if wait > 0:
            sleep(wait)
        _last[0] = time.monotonic()
        pause = MIN_GAP * 2 ** (attempt + 1)
        try:
            with opener(req, timeout=timeout) as resp:
                body = resp.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise CTUnavailable(f"{name} response too large (very many certificates)")
            return json.loads(body or b"[]")
        except urllib.error.HTTPError as e:
            err = f"{name} HTTP {e.code}"
            if e.code == 429:
                ra = str((e.headers or {}).get("Retry-After", "")).strip()
                if ra.isdigit():
                    if int(ra) > MAX_RETRY_AFTER:  # e.g. an hourly quota: do not stall the run
                        raise CTUnavailable(f"{err}: rate limited, retry after {ra} s") from None
                    pause = max(int(ra), 1)
            elif e.code < 500:
                break
        except (OSError, ValueError, RecursionError) as e:  # URLError, timeouts, resets, non-JSON or too deeply nested
            err = f"{name} unavailable: {e}"
        if attempt < retries - 1:
            sleep(pause)
    raise CTUnavailable(err)


def fetch_ct(domain, current_only=False, **kw):
    """crt.sh JSON rows for an already-normalized domain. Raises CTUnavailable after retries.

    An exact-name query misses a certificate that covers a subdomain only via *.parent, so that name is asked too
    (unless the parent is a bare TLD); parse_ct dedupes and filters with covers().
    """
    rows = _fetch_name(domain, current_only, **kw)
    parent = domain.split(".", 1)[-1]
    return rows + _fetch_name("*." + parent, current_only, **kw) if "." in parent else rows


def _fetch_name(domain, current_only, retries=3, timeout=60, sleep=time.sleep, opener=_OPENER.open):
    url = CRT_URL.format(urllib.parse.quote(domain, safe="")) + ("&exclude=expired" if current_only else "")
    path = _cache_path(url)  # keyed by the URL: a cached result of another query form is not reused
    if (hit := _cached(path)) is not None:
        return hit
    entries = _get_json(url, "crt.sh", retries, timeout, sleep, opener)
    if not isinstance(entries, list):
        raise CTUnavailable("crt.sh unavailable: unexpected JSON shape")
    _write_cache(path, entries)
    return entries


def _der_serial(b64):
    """Serial number (lowercase hex) of a base64 DER certificate; None if it does not parse.

    The input is untrusted: every read is bounds-checked, lengths must be definite, at most 4 length bytes and fit
    in the remaining bytes. No loops, so no way to spin.
    """
    try:
        der = base64.b64decode(b64, validate=True)

        def tlv(i, end):
            """(tag, start, stop) of the element at i, which must lie inside der[:end]."""
            if i + 2 > end:
                raise ValueError
            tag, n, i = der[i], der[i + 1], i + 2
            if n & 0x80:
                k = n & 0x7F
                if not 1 <= k <= 4 or i + k > end:  # 0x80 = indefinite length: rejected
                    raise ValueError
                n = int.from_bytes(der[i:i + k], "big")
                i += k
            if n > end - i:
                raise ValueError
            return tag, i, i + n

        tag, i, e = tlv(0, len(der))  # Certificate
        if tag != 0x30:
            return None
        tag, i, e = tlv(i, e)  # TBSCertificate
        if tag != 0x30:
            return None
        tag, s, e2 = tlv(i, e)
        if tag == 0xA0:  # explicit version
            tag, s, e2 = tlv(e2, e)
        return der[s:e2].hex() if tag == 0x02 and e2 > s else None
    except (ValueError, IndexError, TypeError):  # binascii.Error is a ValueError
        return None


def _cs_row(x):
    """Cert Spotter issuance -> a crt.sh-shaped row; None if malformed or the serial cannot be read."""
    try:
        serial = _der_serial(x["cert_der"])
        if serial is None:
            return None
        return {"issuer_name": x["issuer"]["name"], "name_value": "\n".join(x["dns_names"]), "serial_number": serial,
                "not_before": x["not_before"].rstrip("Z"), "not_after": x["not_after"].rstrip("Z")}
    except (KeyError, TypeError, AttributeError):
        return None


def fetch_certspotter(domain, max_pages=MAX_PAGES, retries=3, timeout=60, sleep=time.sleep, opener=_OPENER.open):
    """Cert Spotter unexpired issuances for domain, as crt.sh-shaped rows. Raises CTUnavailable.

    Follows `after` (the last issuance id) for at most max_pages pages. Malformed issuances are skipped.
    """
    path = _cache_path("certspotter:" + domain)
    if (hit := _cached(path)) is not None:
        return hit
    rows, after = [], None
    for _ in range(max_pages):
        url = CS_URL.format(urllib.parse.quote(domain, safe="")) + (f"&after={urllib.parse.quote(after, safe='')}" if after else "")
        page = _get_json(url, "Cert Spotter", retries, timeout, sleep, opener)
        if not isinstance(page, list):
            raise CTUnavailable("Cert Spotter unavailable: unexpected JSON shape")
        if not page:
            break
        rows += [r for r in map(_cs_row, page) if r]
        last = page[-1].get("id") if isinstance(page[-1], dict) else None
        if not isinstance(last, str) or last == after:
            break
        after = last
    _write_cache(path, rows)
    return rows


def _write_cache(path, entries):
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        os.chmod(os.path.dirname(path), 0o700)  # makedirs sets the mode only on creation
        tmp = path + ".tmp"
        try:
            os.unlink(tmp)  # a stale file or a planted symlink: remove the link itself, never write through it
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w") as f:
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
