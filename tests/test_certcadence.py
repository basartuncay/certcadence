import http.server
import base64
import io
import ipaddress
import json
import os
import random
import subprocess
import tempfile
import textwrap
import threading
import time
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout, redirect_stderr
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from certcadence import _serial, analyze, classify, normalize_domain, parse_ct
from certcadence import net, report
from certcadence.__main__ import main

ROOT = Path(__file__).parent.parent
FIX = Path(__file__).parent / "fixtures"
TODAY = date(2026, 11, 20)
BY_NAME = {"le.example": "le_automated", "manual.example": "digicert_manual", "wild.example": "wildcard"}


def load(name):
    return json.loads((FIX / f"{name}.json").read_text())


def run(name, live=None):
    return analyze(name, parse_ct(load(name)), live, TODAY)


class Fixtures(unittest.TestCase):
    def test_precert_and_cert_deduplicated(self):
        rows = load("le_automated")
        self.assertEqual(len(rows), 24)
        self.assertEqual(len(parse_ct(rows)), 12)

    def test_subdomain_certs_filtered_wildcard_kept(self):
        rows = load("wildcard") + load("le_automated")
        self.assertEqual(len(parse_ct(rows, "wild.example")), 2)
        self.assertEqual(len(parse_ct(rows, "www.wild.example")), 2)  # covered by *.wild.example
        self.assertEqual(len(parse_ct(rows, "other.example")), 0)

    def test_gap_over_400_days_ignored(self):
        rows = load("digicert_manual")
        certs = parse_ct(rows)
        del certs[1]  # missing CT data: 2023-12 -> 2025-11 gap
        r = analyze("manual.example", certs, None, TODAY)
        self.assertEqual(r["intervals"], [])
        self.assertEqual(r["verdict"], "at_risk")  # still manual from the 397-day lifetime

    def test_stale_ct_history_not_used_for_cadence(self):
        r = analyze("le.example", parse_ct(load("le_automated")), None, date(2028, 6, 1))
        self.assertEqual((r["intervals"], r["automation"]), ([], "unknown"))
        self.assertTrue(any("too old" in n for n in r["notes"]))

    def test_lets_encrypt_automated_is_ready(self):
        r = run("le_automated")
        self.assertEqual((r["automation"], r["verdict"], r["lifetime_days"]), ("acme-like", "ready", 90))
        self.assertEqual(r["median_renewal_days"], 60)
        self.assertEqual(r["issuer"], "Let's Encrypt")
        self.assertTrue(any("fixed 60-day timer" in n and "2028-02-16" in n for n in r["notes"]))

    def test_one_year_manual_digicert_at_risk(self):
        r = run("digicert_manual")
        self.assertEqual((r["automation"], r["verdict"]), ("manual", "at_risk"))
        self.assertEqual(r["issuer"], "DigiCert, Inc.")
        self.assertEqual(r["lifetime_days"], 397)
        # cap hit 2026-03-15 is past; expected first renewal = 2025-11-15 + median 357.5 days (overdue, before expiry)
        self.assertEqual(r["at_risk_on"], "2026-11-07")
        self.assertIn("200-day cap", r["rule"])
        self.assertEqual([c["fits"] for c in r["caps"]], [False, False, False])

    def test_mixed_uses_newest_series(self):
        r = run("mixed")
        self.assertEqual((r["issuer"], r["automation"], r["verdict"]), ("Let's Encrypt", "acme-like", "ready"))
        self.assertEqual(r["certs_seen"], 6)

    def test_wildcard_200_day_cert_hits_100_day_cap(self):
        r = run("wildcard")
        # renewed at expiry 2026-12-16 (before the 2027-03-15 cap, still 200 days allowed); the next one, 2026-06-01
        # + 2 x 199 days, is the first under the 100-day cap
        self.assertEqual((r["lifetime_days"], r["verdict"], r["at_risk_on"]), (199, "at_risk", "2027-07-04"))

    def test_empty_ct_is_unknown(self):
        r = run("empty")
        self.assertEqual((r["verdict"], r["issuer"]), ("unknown", None))

    def test_live_cert_selects_series_and_overrides_current(self):
        certs = parse_ct(load("mixed"))
        old = certs[1]  # a DigiCert cert still deployed although LE certs exist
        live = {"issuer": "DigiCert, Inc.", "not_before": old["not_before"], "not_after": old["not_after"],
                "serial": old["serial"].upper()}
        r = analyze("mixed.example", certs, live, TODAY)
        self.assertEqual((r["automation"], r["issuer"]), ("manual", "DigiCert, Inc."))
        self.assertIn("a newer certificate is in CT than the one deployed", r["notes"])
        self.assertTrue(any("expired" in n for n in r["notes"]))


    def test_kit_edu_series_spans_sources_and_san_changes(self):
        # Real CT rows (crt.sh, crt.sh &exclude=expired, Cert Spotter). crt.sh lists only the SANs matching the
        # query (4 for 06a478...), Cert Spotter all 18 for 06c2d6...; grouping by exact name set split them.
        certs = parse_ct(load("kit_edu"), "kit.edu")
        live = {"issuer": "Let's Encrypt", "serial": "06C2D647D0BEDF4D3CFBD66D651893A11CE2",
                "not_before": datetime(2026, 10, 30, 23, 6, 14, tzinfo=timezone.utc),
                "not_after": datetime(2027, 1, 28, 23, 6, 13, tzinfo=timezone.utc)}
        r = analyze("kit.edu", certs, live, TODAY)
        # the 2019 LE certs (2-day reissue) lie before a 7-year gap and do not count
        self.assertEqual((r["intervals"], r["automation"], r["verdict"]), ([60], "acme-like", "ready"))
        self.assertEqual(analyze("kit.edu", certs, None, TODAY)["intervals"], [60])

    def test_merckgroup_exact_match_rows_keep_the_90_day_series(self):
        # Real crt.sh rows of ?q=merckgroup.com&match== (from 2025-06). Without match== crt.sh returned 2830 rows
        # ending 2022 (subdomains, oldest first) and &exclude=expired only the live 90-day cert: one-cert series.
        rows = load("merckgroup_com")
        live = study_live("Let's Encrypt", "06A79BCBE924A083FD99F17862582BE00CFD",
                          "2026-10-02T18:02:49+00:00", "2026-12-31T18:02:48+00:00")
        r = analyze("merckgroup.com", parse_ct(rows, "merckgroup.com"), live, TODAY)
        self.assertEqual((r["intervals"][-3:], r["automation"], r["verdict"]), ([60, 59, 59], "acme-like", "ready"))
        unexpired = [x for x in rows if x["not_after"] >= TODAY.isoformat()]
        self.assertEqual(analyze("merckgroup.com", parse_ct(unexpired, "merckgroup.com"), live, TODAY)["intervals"], [])

    def test_issuer_org_same_for_crtsh_quotes_and_certspotter_escapes(self):
        crt = {"issuer_name": 'C=US, O="DigiCert, Inc.", CN=GeoTrust G5', "serial_number": "0a",
               "name_value": "x.example", "not_before": "2026-01-01T00:00:00", "not_after": "2026-07-01T00:00:00"}
        cs = dict(crt, issuer_name="C=US, O=DigiCert\\, Inc., CN=GeoTrust G5")
        self.assertEqual([c["issuer"] for c in parse_ct([crt, cs])], ["DigiCert, Inc."])  # one cert, one org


def study_live(issuer, serial, nb, na):
    return {"issuer": issuer, "serial": serial, "not_before": datetime.fromisoformat(nb),
            "not_after": datetime.fromisoformat(na)}


class Study20261120(unittest.TestCase):
    """Regressions from an 80-domain study of German universities (November 2026); real CT rows, live certs as seen."""

    def test_uni_bonn_parallel_certs_are_not_a_cadence(self):
        # 352 HARICA certs, one every few days (per server/SAN set): the median gap of 2.5 days said READY.
        live = study_live("Hellenic Academic and Research Institutions CA", "0DE0555A8A7069ED4A908A346EB7D35E",
                          "2026-11-19T00:55:26+00:00", "2027-06-06T00:55:25+00:00")
        r = analyze("uni-bonn.de", parse_ct(load("uni_bonn_de"), "uni-bonn.de"), live, TODAY)
        self.assertEqual((r["intervals"], r["automation"], r["verdict"]), ([], "manual", "at_risk"))
        self.assertIn("199-day cadence does not fit the 100-day cap", r["rule"])

    def test_goethe_expired_only_history_is_unknown(self):
        # Only expired DFN certs (2018-2019, 824 days) and the apex does not resolve: no dated risk.
        r = analyze("goethe-university-frankfurt.de", parse_ct(load("goethe_frankfurt"), "goethe-university-frankfurt.de"),
                    {"error": "DNS lookup failed"}, TODAY)
        self.assertEqual((r["verdict"], r["at_risk_on"], r["issuer"]), ("unknown", None, None))
        self.assertIn("no current certificate", r["rule"])

    def test_fh_aachen_paired_issuances_are_one_event(self):
        # GTS 90-day certs issued in pairs (gaps 57, 1, 57, 1, ...) were labelled irregular.
        live = study_live("Google Trust Services", "22942AC956AE53D10E50D80224210535",
                          "2026-09-24T18:44:25+00:00", "2026-12-23T19:44:15+00:00")
        r = analyze("fh-aachen.de", parse_ct(load("fh_aachen_de"), "fh-aachen.de"), live, TODAY)
        self.assertEqual((r["automation"], r["verdict"]), ("acme-like", "ready"))
        self.assertEqual(set(r["intervals"]), {59})

    def test_uni_stuttgart_parallel_lines_are_not_a_cadence(self):
        # 199/365-day HARICA lines 20-90 days apart (beyond the event window) gave a 39-day median and READY.
        live = study_live("Hellenic Academic and Research Institutions CA", "36FA063DAC4F169ECEFC01DB256D872F",
                          "2026-10-12T06:21:29+00:00", "2027-04-29T06:21:28+00:00")
        r = analyze("uni-stuttgart.de", parse_ct(load("uni_stuttgart_de"), "uni-stuttgart.de"), live, TODAY)
        self.assertEqual((r["median_renewal_days"], r["automation"], r["verdict"], r["at_risk_on"]),
                         (39, "manual", "at_risk", "2027-04-29"))
        self.assertIn("199-day cadence does not fit the 100-day cap", r["rule"])

    def test_short_lived_renewals_stay_apart(self):
        # the 7-day floor is capped at half the lifetime: 6-day certs renewed every 4 days are 4-day intervals
        r = analyze("x.example", series("Let's Encrypt", date(2026, 11, 18), 4, 6), None, TODAY)
        self.assertEqual(r["intervals"], [4, 4, 4])


class CrtSh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_5xx_retries_with_backoff_then_unavailable(self):
        calls, sleeps = [], []

        def opener(req, timeout):
            calls.append(req.full_url)
            raise urllib.error.HTTPError(req.full_url, 502, "Bad Gateway", {}, None)

        with self.assertRaises(net.CTUnavailable) as cm:
            net.fetch_ct("example.com", opener=opener, sleep=sleeps.append)
        self.assertIn("502", str(cm.exception))
        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[0], "https://crt.sh/?q=example.com&match==&output=json")
        self.assertIn(6.0, sleeps)
        self.assertIn(12.0, sleeps)

    def test_5xx_domain_still_gets_a_result(self):
        r = analyze("example.com", [], None, TODAY, ct_error="crt.sh HTTP 503")
        self.assertEqual((r["verdict"], r["ct_error"]), ("unknown", "crt.sh HTTP 503"))

    def test_subdomain_also_queries_its_covering_wildcard(self):
        wild = [dict(r, name_value="*.wild.example") for r in load("wildcard")]
        urls = []

        def opener(req, timeout):
            urls.append(req.full_url)
            return io.BytesIO(json.dumps(wild if "q=%2A.wild.example" in req.full_url else []).encode())

        rows = net.fetch_ct("www.wild.example", opener=opener, sleep=lambda s: None)
        self.assertEqual(urls, ["https://crt.sh/?q=www.wild.example&match==&output=json",
                                "https://crt.sh/?q=%2A.wild.example&match==&output=json"])
        self.assertTrue(parse_ct(rows, "www.wild.example"))
        self.assertFalse(parse_ct(rows, "wild.example"))  # a wildcard does not cover its apex
        urls.clear()
        net.fetch_ct("wild.example", opener=opener, sleep=lambda s: None)
        self.assertEqual(len(urls), 1)  # apex: no wildcard query

    def test_success_is_cached(self):
        body = json.dumps(load("le_automated")).encode()
        n = []

        def opener(req, timeout):
            n.append(1)
            return io.BytesIO(body)

        a = net.fetch_ct("le.example", opener=opener, sleep=lambda s: None)
        b = net.fetch_ct("le.example", opener=opener, sleep=lambda s: None)
        self.assertEqual(a, b)
        self.assertEqual(len(n), 1)

    def test_outage_html_page_is_handled(self):
        with self.assertRaises(net.CTUnavailable):
            net.fetch_ct("x.example", opener=lambda req, timeout: io.BytesIO(b"<html>busy</html>"),
                         sleep=lambda s: None)

    def test_malformed_rows_skipped(self):
        good = load("le_automated")[0]
        rows = [1, None, "x", [], {"name_value": 5}, {"name_value": "le.example", "serial_number": 7,
                "not_before": 1, "not_after": None}, {"issuer_ca_id": [1]}, good]
        self.assertEqual(len(parse_ct(rows)), 1)
        self.assertEqual(parse_ct([1]), [])

    def test_deeply_nested_json_is_unavailable(self):
        deep = b"[" * 100000 + b"]" * 100000
        with self.assertRaises(net.CTUnavailable):
            net.fetch_ct("x.example", opener=lambda req, timeout: io.BytesIO(deep), sleep=lambda s: None)

    def test_bad_cache_is_ignored(self):
        def opener(req, timeout):
            return io.BytesIO(b"[]")
        net.fetch_ct("c.example", opener=opener, sleep=lambda s: None)
        [path] = Path(self.tmp.name, "certcadence").glob("*.json")
        for bad in ["[" * 100000, '{"fetched": 9e99, "entries": 5}', '{"fetched": "x", "entries": []}', "[1]"]:
            path.write_text(bad)
            self.assertEqual(net.fetch_ct("c.example", opener=opener, sleep=lambda s: None), [])

    def _fetch(self, calls):
        def opener(req, timeout):
            calls.append(1)
            return io.BytesIO(b"[]")
        return net.fetch_ct("c.example", opener=opener, sleep=lambda s: None)

    @unittest.skipIf(os.name == "nt", "POSIX modes and symlinks")
    def test_cache_file_is_private(self):
        self._fetch([])
        [path] = Path(self.tmp.name, "certcadence").glob("*.json")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == "nt", "POSIX symlinks")
    def test_planted_tmp_symlink_is_not_followed(self):
        self._fetch([])
        [path] = Path(self.tmp.name, "certcadence").glob("*.json")
        path.unlink()
        victim = Path(self.tmp.name, "victim")
        victim.write_text("keep")
        os.symlink(victim, str(path) + ".tmp")
        self._fetch([])
        self.assertEqual(victim.read_text(), "keep")
        self.assertTrue(path.exists())  # the cache was still written, through a fresh file

    @unittest.skipIf(os.name == "nt", "POSIX symlinks")
    def test_symlinked_cache_dir_is_ignored_on_read(self):
        calls = []
        self._fetch(calls)
        cdir = Path(self.tmp.name, "certcadence")
        real = Path(self.tmp.name, "real")
        cdir.rename(real)
        cdir.symlink_to(real)
        self._fetch(calls)
        self.assertEqual(len(calls), 2)  # the fresh entry in the linked directory was not used

    def test_bad_response_gives_unknown_for_that_domain_only(self):
        real = net.fetch_ct
        bodies = {"bad1.example": b"[1]", "bad2.example": b'[{"name_value": 5}]',
                  "bad3.example": b"[" * 100000, "manual.example": json.dumps(load("digicert_manual")).encode()}

        def fetch(d, current_only=False):
            return real(d, current_only, retries=1, sleep=lambda s: None,
                        opener=lambda req, timeout: io.BytesIO(bodies[d]))

        out = io.StringIO()
        with mock.patch.object(net, "fetch_ct", side_effect=fetch), \
             mock.patch.object(net, "fetch_certspotter", return_value=[]), \
             mock.patch.object(net, "fetch_live", return_value={"error": "offline test"}), redirect_stdout(out):
            code = main(list(bodies) + ["--json", "--today", "2026-11-20"])
        self.assertEqual(code, 0)
        verdicts = {r["domain"]: r["verdict"] for r in json.loads(out.getvalue())}
        self.assertEqual(verdicts, {"bad1.example": "unknown", "bad2.example": "unknown",
                                    "bad3.example": "unknown", "manual.example": "at_risk"})


class Security(unittest.TestCase):
    def test_redirect_off_crtsh_refused(self):
        hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                target = {"/meta": "http://169.254.169.254/latest/meta-data/", "/local": "/landed",
                          "/http": "http://crt.sh/", "/port": "https://crt.sh:8443/",
                          "/userinfo": "https://crt.sh@127.0.0.1/"}.get(self.path)
                self.send_response(302 if target else 200)
                if target:
                    self.send_header("Location", target)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            for path in ["/meta", "/local", "/http", "/port", "/userinfo"]:
                with self.assertRaises(urllib.error.HTTPError, msg=path) as cm:
                    net._OPENER.open(base + path, timeout=5)
                self.assertIn("refused redirect", str(cm.exception.reason))
            self.assertNotIn("/landed", hits)
        finally:
            srv.shutdown()
            srv.server_close()
        ok = net._SameHostRedirects().redirect_request(
            urllib.request.Request("https://crt.sh/?q=b.example"), None, 302, "Found", {}, "https://crt.sh/?q=a.example&output=json")
        self.assertEqual(ok.full_url, "https://crt.sh/?q=a.example&output=json")

    def test_domain_validation(self):
        self.assertEqual(normalize_domain(" Example.COM. "), "example.com")
        self.assertEqual(normalize_domain("bücher.de"), "xn--bcher-kva.de")
        for bad in ["https://example.com", "example.com/path", "example.com:443", "*.example.com",
                    "a&output=json.com", "example.com?x=1", "localhost", "-a.com", "a..com", "a b.com", "foo\n.com", "", "x" * 300 + ".com",
                    "127.1", "0x7f.1", "1.0x7f", "example.123"]:
            with self.assertRaises(ValueError, msg=bad):
                normalize_domain(bad)

    def test_ip_refused_unless_allowed(self):
        with self.assertRaises(ValueError):
            normalize_domain("10.0.0.1")
        self.assertEqual(normalize_domain("10.0.0.1", allow_private=True), "10.0.0.1")

    def test_private_resolution_refused(self):
        self.assertIn("non-public", net.fetch_live("localhost")["error"])

    def test_public_address_check(self):
        ok = ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "2a00:1450:4001::1", "64:ff9b::808:808"]
        refused = ["10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.0.8", "192.0.0.200",
                   "224.0.0.1", "239.1.2.3", "255.255.255.255", "0.0.0.0",
                   "::1", "::", "fe80::1", "fc00::1", "::ffff:10.0.0.1", "ff02::1", "100::1",
                   "2002:a00:1::1", "2002:808:808::1",  # 6to4, private and public embedded
                   "64:ff9b:1::a00:1", "64:ff9b:1::808:808",  # local-use NAT64
                   "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
                   "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe",  # well-known NAT64 to private
                   "2001:db8::1", "3fff::1", "4000::1", "1000::1"]
        for a in ok:
            self.assertTrue(net.is_public(ipaddress.ip_address(a)), a)
        for a in refused:
            self.assertFalse(net.is_public(ipaddress.ip_address(a)), a)

    def test_html_escapes_everything(self):
        r = analyze("evil.example", [], None, TODAY)
        r.update(issuer='<script>alert(1)</script>', notes=['"><img src=x onerror=1>'])
        page = report.html([r], TODAY)
        self.assertNotIn("<script>alert", page)
        self.assertNotIn("<img", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("http://", page.replace("https://", ""))  # no external requests
        self.assertNotIn("<script", page)


class LiveDeadline(unittest.TestCase):
    """fetch_live with fake DNS, sockets and TLS: no network."""

    def setUp(self):
        self.log = []
        self.connect_delay, self.connect_ok = 0.0, False
        test = self

        class Sock:
            def __init__(self, family, type):
                self.timeout = None

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def settimeout(self, t):
                self.timeout = t
                test.log.append(("timeout", t))

            def connect(self, addr):
                time.sleep(test.connect_delay)
                test.log.append(("connect", addr[0]))
                if not test.connect_ok:
                    raise ConnectionRefusedError("refused")

        class Ctx:
            def wrap_socket(self, sock, server_hostname):
                test.log.append(("handshake", sock.timeout))
                raise TimeoutError("handshake timed out")

        for p in (mock.patch.object(net.socket, "socket", Sock),
                  mock.patch.object(net.ssl, "create_default_context", Ctx)):
            p.start()
            self.addCleanup(p.stop)

    def dns(self, n):
        infos = [(2, 1, 6, "", (f"8.8.8.{i}", 443)) for i in range(n)]
        return mock.patch.object(net.socket, "getaddrinfo", return_value=infos)

    def test_hung_dns_times_out(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        with mock.patch.object(net.socket, "getaddrinfo", side_effect=lambda *a, **k: gate.wait()), \
             mock.patch.object(net, "DEADLINE", 0.2):
            t = time.monotonic()
            r = net.fetch_live("slow.example")
        self.assertLess(time.monotonic() - t, 1)
        self.assertIn("DNS lookup failed: no answer within 0.2 s", r["error"])

    def test_at_most_four_addresses(self):
        with self.dns(6):
            r = net.fetch_live("many.example")
        self.assertEqual([x for x in self.log if x[0] == "connect"],
                         [("connect", f"8.8.8.{i}") for i in range(4)])
        self.assertIn("TLS connect failed", r["error"])

    def test_deadline_spans_all_addresses(self):
        self.connect_delay = 0.12
        with self.dns(4), mock.patch.object(net, "DEADLINE", 0.3):
            r = net.fetch_live("slow.example")
        self.assertEqual(sum(x[0] == "connect" for x in self.log), 3)  # the 4th starts after 0.36 s
        timeouts = [x[1] for x in self.log if x[0] == "timeout"]
        self.assertTrue(all(0 < t <= 0.3 for t in timeouts), timeouts)
        self.assertEqual(timeouts, sorted(timeouts, reverse=True))
        self.assertIn("deadline of 0.3 s per domain reached", r["error"])

    def test_handshake_gets_only_the_remaining_time(self):
        self.connect_delay, self.connect_ok = 0.2, True
        with self.dns(1), mock.patch.object(net, "DEADLINE", 0.3):
            r = net.fetch_live("slow.example")
        [(_, hs)] = [x for x in self.log if x[0] == "handshake"]
        self.assertTrue(0 < hs <= 0.1, hs)
        self.assertIn("handshake timed out", r["error"])

    def test_per_operation_cap_still_applies(self):
        with self.dns(1):
            net.fetch_live("fast.example", timeout=10)
        self.assertEqual(self.log[0], ("timeout", 10))


class Cli(unittest.TestCase):
    def cli(self, *args):
        return self.cli_at("2026-11-20", *args)

    def cli_at(self, today, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(net, "fetch_ct", side_effect=lambda d, current_only=False: load(BY_NAME.get(d, "empty"))), \
             mock.patch.object(net, "fetch_certspotter", return_value=[]), \
             mock.patch.object(net, "fetch_live", return_value={"error": "offline test"}), \
             redirect_stdout(out), redirect_stderr(err):
            code = main(list(args) + ["--today", today])
        return code, out.getvalue(), err.getvalue()

    def test_fail_within(self):
        self.assertEqual(self.cli("le.example", "--fail-within", "30")[0], 0)
        code, _, err = self.cli("manual.example", "le.example", "--fail-within", "30")
        self.assertEqual(code, 1)
        self.assertIn("manual.example", err)
        self.assertEqual(self.cli("wild.example", "--fail-within", "30")[0], 0)  # 2027-03-15 is later

    def test_json_and_html(self):
        with tempfile.TemporaryDirectory() as t:
            out = os.path.join(t, "r.html")
            code, stdout, _ = self.cli("manual.example", "--json", "--html", out)
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(stdout)[0]["verdict"], "at_risk")
            self.assertIn("AT RISK on 2026-11-07", Path(out).read_text())

    def test_file_input_and_bad_domain(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# my domains\nempty.example\n\n")
        try:
            code, out, _ = self.cli("--file", f.name)
            self.assertIn("empty.example  UNKNOWN", out)
        finally:
            os.unlink(f.name)
        with self.assertRaises(SystemExit) as cm:
            self.cli("https://evil.example/")
        self.assertEqual(cm.exception.code, 2)

    def test_unreadable_file_or_html_is_usage_error(self):
        with tempfile.TemporaryDirectory() as t:
            for args in (["--file", os.path.join(t, "missing.txt")],
                         ["le.example", "--html", os.path.join(t, "no", "dir", "r.html")]):
                with self.assertRaises(SystemExit, msg=args) as cm:
                    self.cli(*args)
                self.assertEqual(cm.exception.code, 2)

    def test_all_unknown_warns_with_fail_within(self):
        code, _, err = self.cli("empty.example", "--fail-within", "30")
        self.assertEqual(code, 0)
        self.assertIn("no domain could be checked", err)
        self.assertNotIn("no domain could be checked", self.cli("empty.example")[2])
        self.assertNotIn("no domain could be checked", self.cli("empty.example", "le.example", "--fail-within", "30")[2])


def cert(issuer, start, days, names=("x.example",), serial=None):
    nb = datetime.combine(start, datetime.min.time(), timezone.utc)
    return {"issuer": issuer, "names": frozenset(names), "serial": serial or start.isoformat(),
            "not_before": nb, "not_after": nb + timedelta(days=days)}


def series(issuer, last, every, life, n=4):
    return [cert(issuer, last - timedelta(days=every * i), life) for i in reversed(range(n))]


class Review(unittest.TestCase):
    def test_live_cert_not_in_ct_ignores_other_issuers_history(self):
        le_only = [c for c in parse_ct(load("mixed")) if c["issuer"] == "Let's Encrypt"]
        live = {"issuer": "DigiCert, Inc.", "serial": "0bad",
                "not_before": datetime(2026, 11, 1, tzinfo=timezone.utc),
                "not_after": datetime(2027, 12, 2, 23, 59, 59, tzinfo=timezone.utc)}
        r = analyze("mixed.example", le_only, live, TODAY)
        self.assertEqual((r["intervals"], r["verdict"], r["at_risk_on"]), ([], "at_risk", "2027-12-02"))
        self.assertEqual(r["at_risk_on"], analyze("mixed.example", [], live, TODAY)["at_risk_on"])

    def test_live_cert_not_in_ct_uses_same_issuer_series(self):
        certs = parse_ct(load("mixed"))
        last = certs[1]  # newest DigiCert in CT; the live one is its successor, not yet in crt.sh
        live = {"issuer": "DigiCert, Inc.", "serial": "0bad", "not_before": last["not_before"] + timedelta(days=365),
                "not_after": last["not_after"] + timedelta(days=365)}
        r = analyze("mixed.example", certs, live, date(2026, 5, 1))
        self.assertEqual((r["intervals"], r["issuer"]), ([365], "DigiCert, Inc."))

    def test_at_risk_on_is_expected_first_renewal(self):
        code, out, err = Cli().cli_at("2026-10-20", "manual.example", "--json", "--fail-within", "30")
        self.assertEqual(json.loads(out)[0]["at_risk_on"], "2026-11-07")  # 2025-11-15 + 357.5 days
        self.assertEqual(code, 1)
        self.assertIn("manual.example", err)

    def test_classify_rules(self):
        self.assertEqual(classify(90, [89, 89, 89])[0], "manual")
        auto, why = classify(90, [20, 60, 85, 30])
        self.assertEqual(auto, "manual")
        self.assertIn("irregular", why)
        # rule 2 is exclusive: renewing at exactly 85% of the lifetime is on time, above it is not
        self.assertEqual(classify(100, [85, 85, 85])[0], "acme-like")
        self.assertEqual(classify(100, [86, 86, 86])[0], "manual")
        self.assertEqual(classify(60, [51, 51, 51])[0], "acme-like")

    def test_le_renewed_at_expiry_hits_64_day_cap(self):
        r = analyze("x.example", series("Let's Encrypt", date(2026, 11, 10), 89, 90), None, TODAY)
        # next renewal 2027-02-07 is 3 days before the 64-day cap; the one after, 2026-11-10 + 2 x 89, is under it
        self.assertEqual((r["automation"], r["verdict"], r["at_risk_on"]), ("manual", "at_risk", "2027-05-07"))
        self.assertIn("64-day cap", r["rule"])

    def test_cadence_equal_to_cap_fits(self):
        # manual: 64-day cadence fits the 64-day cap, breaks at the next shorter one (LE 45 days)
        r = analyze("x.example", series("Let's Encrypt", date(2026, 11, 10), 64, 70), None, TODAY)
        self.assertEqual(r["automation"], "manual")
        self.assertIn("45-day cap", r["rule"])
        self.assertTrue(next(c["fits"] for c in r["caps"] if c["max_days"] == 64))
        # ACME-like: a fixed 64-day timer still works under the 64-day cap; the 45-day cap breaks it
        r = analyze("x.example", series("Let's Encrypt", date(2026, 11, 10), 64, 90), None, TODAY)
        self.assertEqual(r["automation"], "acme-like")
        [note] = [n for n in r["notes"] if "fixed 64-day timer" in n]
        self.assertIn("45-day cap on 2028-02-16", note)

    def test_serial_normalisation(self):
        self.assertEqual(_serial("00:3A:00:7A:A5:99"), _serial("3a007aa599"))
        certs = parse_ct(load("mixed"))
        old = certs[1]
        live = {"issuer": "DigiCert, Inc.", "not_before": old["not_before"], "not_after": old["not_after"],
                "serial": "00" + old["serial"].upper()}
        r = analyze("mixed.example", certs, live, TODAY)
        self.assertNotIn("live certificate not in crt.sh results (crt.sh can lag behind the CT logs, "
                         "or the certificate covers another name set)", r["notes"])
        self.assertEqual(r["automation"], "manual")


class Truncation(unittest.TestCase):
    """crt.sh returned only old rows: the CLI asks again for currently valid certs."""

    def run_cli(self, current):
        old = [e for e in load("le_automated") if e["not_before"] < "2025-12-01"]
        calls = []

        def fetch(d, current_only=False):
            calls.append(current_only)
            return current() if current_only else old

        out = io.StringIO()
        with mock.patch.object(net, "fetch_ct", side_effect=fetch), \
             mock.patch.object(net, "fetch_certspotter", return_value=[]), \
             mock.patch.object(net, "fetch_live", return_value={"error": "offline test"}), redirect_stdout(out):
            main(["le.example", "--source", "crtsh", "--json", "--today", "2026-11-20"])
        return calls, json.loads(out.getvalue())[0]

    def test_second_fetch_merged_and_deduped(self):
        rows = load("le_automated")
        calls, r = self.run_cli(lambda: [e for e in rows if e["not_before"] >= "2025-12-01"] + rows[:2])
        self.assertEqual(calls, [False, True])
        self.assertEqual((r["certs_seen"], r["verdict"], r["ct_error"]), (12, "ready", None))

    def test_second_fetch_unavailable_keeps_first_rows(self):
        def down():
            raise net.CTUnavailable("crt.sh HTTP 502")
        calls, r = self.run_cli(down)
        self.assertEqual(calls, [False, True])
        self.assertEqual(r["certs_seen"], 6)
        self.assertEqual(r["ct_error"], "current certificates: crt.sh HTTP 502")


def cs_pages(*names):
    return [json.dumps(load(n)).encode() for n in names]


class CertSpotter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": self.tmp.name})
        self.env.start()
        net._last[0] = 0.0

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def fetch(self, bodies, **kw):
        """bodies: list of bytes, or HTTPError/OSError instances, served in order; returns (rows, urls)."""
        urls, it = [], iter(bodies)

        def opener(req, timeout):
            urls.append(req.full_url)
            b = next(it)
            if isinstance(b, Exception):
                raise b
            return io.BytesIO(b)

        kw.setdefault("sleep", lambda s: None)
        return net.fetch_certspotter("le.example", opener=opener, **kw), urls

    def test_parse_pagination_and_serial_from_der(self):
        rows, urls = self.fetch(cs_pages("certspotter_page1", "certspotter_page2") + [b"[]"])
        self.assertEqual(len(urls), 3)
        self.assertIn("domain=le.example&include_subdomains=false", urls[0])
        self.assertIn("expand=dns_names&expand=issuer&expand=cert_der", urls[0])
        self.assertNotIn("after=", urls[0])
        self.assertTrue(urls[1].endswith("&after=101"))
        self.assertTrue(urls[2].endswith("&after=102"))
        self.assertEqual([r["serial_number"] for r in rows], ["3a007a29dd", "3a007a48cc", "00ff"])
        certs = parse_ct(rows, "le.example")
        self.assertEqual(certs[0]["issuer"], "Let's Encrypt")
        self.assertEqual(certs[0]["not_after"], datetime(2026, 11, 26, 7, 59, 59, tzinfo=timezone.utc))

    def test_page_cap(self):
        rows, urls = self.fetch(cs_pages("certspotter_page1", "certspotter_page2") * 5, max_pages=2)
        self.assertEqual(len(urls), 2)
        self.assertEqual(len(rows), 3)

    def test_dedupes_against_crtsh_by_issuer_and_serial(self):
        rows, _ = self.fetch(cs_pages("certspotter_page1", "certspotter_page2") + [b"[]"])
        crt = [e for e in load("le_automated") if e["not_before"] < "2026-10-01"]
        merged = parse_ct(crt + rows, "le.example")
        self.assertEqual(len(merged), len(parse_ct(load("le_automated"))) + 1)  # only the 00ff cert is new
        self.assertEqual(len({(c["issuer"], c["serial"]) for c in merged}), len(merged))

    def test_429_honors_retry_after_then_succeeds(self):
        sleeps = []
        err = urllib.error.HTTPError("u", 429, "Too Many Requests", {"Retry-After": "7"}, None)
        rows, urls = self.fetch([err] + cs_pages("certspotter_page2") + [b"[]"], sleep=sleeps.append)
        self.assertEqual(len(urls), 3)
        self.assertIn(7, sleeps)
        self.assertEqual(len(rows), 1)

    def test_429_with_long_retry_after_gives_up(self):
        err = urllib.error.HTTPError("u", 429, "Too Many Requests", {"Retry-After": "3000"}, None)
        with self.assertRaises(net.CTUnavailable) as cm:
            self.fetch([err] * 3)
        self.assertIn("429", str(cm.exception))

    def test_malformed_data_is_unavailable_or_skipped(self):
        for body in (b"<html>busy</html>", b'{"error": 1}', b"[" * 100000):
            with self.assertRaises(net.CTUnavailable):
                self.fetch([body], retries=1)
        good = load("certspotter_page2")[0]
        bad = [1, None, {"id": "9"}, {**good, "cert_der": "!!notbase64"}, {**good, "cert_der": "MAA="},
               {**good, "not_before": None}, {**good, "issuer": 5}]
        rows, _ = self.fetch([json.dumps(bad + [good]).encode(), b"[]"])
        self.assertEqual([r["serial_number"] for r in rows], ["00ff"])
        # a row that survives conversion but has a bad date is dropped by parse_ct
        self.assertEqual(parse_ct([{**rows[0], "not_after": "garbage"}], "le.example"), [])

    def test_cached(self):
        rows, urls = self.fetch(cs_pages("certspotter_page2") + [b"[]"])
        again, urls2 = self.fetch([])
        self.assertEqual(rows, again)

    def test_redirect_only_same_https_host(self):
        h = net._SameHostRedirects()
        req = urllib.request.Request("https://api.certspotter.com/v1/issuances?domain=a.example")
        for bad in ("https://crt.sh/", "http://api.certspotter.com/", "https://api.certspotter.com:8443/",
                    "http://169.254.169.254/"):
            with self.assertRaises(urllib.error.HTTPError):
                h.redirect_request(req, None, 302, "Found", {}, bad)
        ok = h.redirect_request(req, None, 302, "Found", {}, "https://api.certspotter.com/v1/other")
        self.assertEqual(ok.full_url, "https://api.certspotter.com/v1/other")

    def cli(self, *args, crt=None, cs=None, live=None):
        out = io.StringIO()
        calls = []

        def fetch_ct(d, current_only=False):
            calls.append("crtsh")
            if isinstance(crt, Exception):
                raise crt
            return crt if crt is not None else load("le_automated")

        def fetch_cs(d):
            calls.append("certspotter")
            if isinstance(cs, Exception):
                raise cs
            return cs or []

        with mock.patch.object(net, "fetch_ct", side_effect=fetch_ct), \
             mock.patch.object(net, "fetch_certspotter", side_effect=fetch_cs), \
             mock.patch.object(net, "fetch_live", return_value=live or {"error": "offline test"}), redirect_stdout(out):
            main(["le.example", "--json", "--today", "2026-11-20", *args])
        return calls, json.loads(out.getvalue())[0]

    def cs_rows(self):
        rows, _ = self.fetch(cs_pages("certspotter_page1", "certspotter_page2") + [b"[]"])
        return rows

    def test_auto_skips_certspotter_when_crtsh_has_current_certs(self):
        calls, r = self.cli()
        self.assertEqual(calls, ["crtsh"])
        self.assertEqual(r["verdict"], "ready")

    def test_auto_queries_certspotter_when_live_cert_missing_from_crtsh(self):
        live = {"issuer": "Let's Encrypt", "not_before": datetime(2026, 11, 1, tzinfo=timezone.utc),
                "not_after": datetime(2027, 1, 30, tzinfo=timezone.utc), "serial": "DE:AD:BE:EF"}
        calls, _ = self.cli(live=live)
        self.assertEqual(calls, ["crtsh", "certspotter"])
        known = parse_ct(load("le_automated"))[-1]["serial"]
        calls, _ = self.cli(live=dict(live, serial=known))  # live cert is in crt.sh: no second source
        self.assertEqual(calls, ["crtsh"])

    def test_auto_falls_back_when_crtsh_is_down(self):
        calls, r = self.cli(crt=net.CTUnavailable("crt.sh HTTP 502"), cs=self.cs_rows())
        self.assertEqual(calls, ["crtsh", "certspotter"])
        self.assertEqual((r["certs_seen"], r["ct_error"]), (3, None))

    def test_both_sources_error_reported(self):
        calls, r = self.cli(crt=net.CTUnavailable("crt.sh HTTP 502"), cs=net.CTUnavailable("Cert Spotter HTTP 429"))
        self.assertEqual(r["verdict"], "unknown")
        self.assertEqual(r["ct_error"], "crt.sh HTTP 502; Cert Spotter HTTP 429")

    def test_source_choices(self):
        calls, r = self.cli("--source", "certspotter", cs=self.cs_rows())
        self.assertEqual((calls, r["certs_seen"]), (["certspotter"], 3))
        calls, r = self.cli("--source", "both", cs=self.cs_rows())
        self.assertEqual(calls, ["crtsh", "certspotter"])
        self.assertEqual(r["certs_seen"], len(parse_ct(load("le_automated"))) + 1)
        calls, _ = self.cli("--source", "crtsh", crt=[])
        self.assertEqual(calls, ["crtsh", "crtsh"])  # crt.sh only: no fallback even with nothing found


class DerSerial(unittest.TestCase):
    REAL = load("real_cert")
    DER = base64.b64decode(REAL["cert_der"])

    def test_matches_openssl_serial(self):
        got = net._der_serial(self.REAL["cert_der"])
        self.assertEqual(got.lstrip("0"), self.REAL["openssl_serial"].lower())  # DER keeps a sign-padding 00

    def test_rejects_indefinite_oversized_and_long_lengths(self):
        enc = lambda b: base64.b64encode(b).decode()
        for bad in (b"\x30\x80" + self.DER[2:],  # indefinite length
                    b"\x30\x84\xff\xff\xff\xff" + self.DER[4:],  # longer than the buffer
                    b"\x30\x85\x00\x00\x00\x00\x10" + self.DER[4:],  # length-of-length 5
                    b"\x30\x82", b"\x30", b"", self.DER[:20]):
            self.assertIsNone(net._der_serial(enc(bad)), bad[:8])
        self.assertIsNone(net._der_serial("!!not base64"))
        self.assertIsNone(net._der_serial(None))

    def test_fuzz_never_raises(self):
        rng = random.Random(1234)
        cases = [bytes(rng.randrange(256) for _ in range(rng.randrange(0, 80))) for _ in range(1000)]
        cases += [self.DER[:rng.randrange(len(self.DER))] for _ in range(500)]
        for _ in range(500):
            b = bytearray(self.DER)
            for _ in range(rng.randrange(1, 4)):
                b[rng.randrange(min(len(b), 40))] ^= 1 << rng.randrange(8)  # flips in the header region hit lengths/tags
            cases.append(bytes(b))
        t = time.monotonic()
        for c in cases:
            got = net._der_serial(base64.b64encode(c).decode())
            self.assertTrue(got is None or isinstance(got, str))
        self.assertLess(time.monotonic() - t, 2)


class Action(unittest.TestCase):
    def test_workspace_files_do_not_shadow_modules(self):
        yml = (ROOT / "action.yml").read_text()
        script = textwrap.dedent(yml.split("run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as ws:
            marker = os.path.join(ws, "pwned")
            evil = f"open({marker!r}, 'w').close()\n"
            for name in ("json.py", "argparse.py", "datetime.py"):
                Path(ws, name).write_text(evil)
            Path(ws, "certcadence").mkdir()
            Path(ws, "certcadence", "__init__.py").write_text(evil)
            Path(ws, "certcadence", "__main__.py").write_text(evil)
            env = dict(os.environ, GITHUB_ACTION_PATH=str(ROOT), PYTHONPATH=ws, CC_DOMAINS="https://bad.example/",
                       CC_FILE="", CC_DAYS="30", CC_HTML="")
            # an invalid domain makes the real CLI exit 2 before any network access
            p = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                               cwd=ws, env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("not a domain name", p.stderr)
            self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
