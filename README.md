# certcadence

[![ci](https://github.com/basartuncay/certcadence/actions/workflows/ci.yml/badge.svg)](https://github.com/basartuncay/certcadence/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Will your TLS certificate renewals survive the shrinking validity caps?

> **Status: working tool.** Python standard library only, 72 tests, runs in CI on Python 3.9 and 3.13. A verdict is a
> heuristic read from public Certificate Transparency data, not a guarantee: read [Limits](#limits) before you act on one.

The CA/Browser Forum (ballot SC-081v3) cuts the maximum lifetime of public TLS certificates in steps, and Let's Encrypt shortens its default lifetime too:

| From | Max lifetime | Source |
|---|---|---|
| 2026-03-15 | 200 days | CA/B Forum Baseline Requirements 6.3.2 |
| 2027-02-10 | 64 days (Let's Encrypt default) | Let's Encrypt |
| 2027-03-15 | 100 days | CA/B Forum |
| 2028-02-16 | 45 days (Let's Encrypt default) | Let's Encrypt |
| 2029-03-15 | 47 days | CA/B Forum |

A domain renewed by hand once a year cannot keep that rhythm. certcadence takes a list of domains, looks at how each one has actually been renewed, and tells you which cap date breaks it. Sources and quotes: [docs/sources.md](docs/sources.md).

## Use

Python 3.9+, standard library only, no packaging: clone the repo and run it from the checkout.

```sh
git clone https://github.com/basartuncay/certcadence && cd certcadence
python3 -m certcadence example.com python.org
python3 -m certcadence --file domains.txt --html report.html
python3 -m certcadence example.com --json
python3 -m certcadence --file domains.txt --fail-within 30   # exit 1 if any domain is at risk within 30 days
```

`--source auto|crtsh|certspotter|both` picks the Certificate Transparency source (default `auto`: crt.sh, plus Cert Spotter when crt.sh fails or shows no current certificate). `--today YYYY-MM-DD` evaluates as of another date. `--allow-private` allows IP addresses and hosts that resolve to private addresses (refused by default).

Output per domain: issuer, current lifetime, median renewal interval, automation guess, verdict (`READY`, `AT RISK on <date>`, `UNKNOWN`) and the exact rule that produced it.

```
python.org  AT RISK on 2026-11-16
  issuer: GlobalSign nv-sa   lifetime: 397 d   median renewal: 307 d   certs in CT: 75   automation: manual
  rule: manual (397-day certificates: longer than any ACME default (<= 100 days)); a 307-day cadence does not fit
        the 200-day cap (CA/B Forum SC-081, from 2026-03-15); first renewal under it: 2026-11-16
        (first expected renewal on or after the cap date)
  live: GlobalSign nv-sa, 2026-01-13 to 2027-02-14
```
(Run on 2026-11-19. The date is in the past: by its own cadence the domain was due to renew on 2026-11-16, and its next certificate can last at most 200 days. The current certificate is valid until 2027-02-14.)

Exit codes: 0 when the run finished (also when a domain is AT RISK, unless `--fail-within` is given); 1 when `--fail-within DAYS` finds a domain at risk on or before today + DAYS; 2 for usage errors such as no domain, an IP address (short forms like `127.1` included) or an unreadable `--file`.

### GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: basartuncay/certcadence@v0.1.0   # composite action, needs only python3 on the runner
  with:
    file: domains.txt            # or domains: "example.com www.example.com"
    fail-within-days: 30
    html: certcadence.html       # optional; upload it with actions/upload-artifact
```

The job fails when any domain is at risk on or before today + `fail-within-days`. If no domain could be checked at all (every verdict `UNKNOWN`), it prints a warning but does not fail. Run it on a weekly schedule.

## How the inference works

1. **Certificate Transparency.** Every publicly trusted certificate is logged. certcadence asks [crt.sh](https://crt.sh) for certificates naming exactly that domain (`?q=<domain>&match==&output=json`; without `match==` crt.sh also returns every subdomain certificate and cuts large result sets to the oldest rows, which loses the recent expired certificates of a 90-day series), drops the precertificate duplicates (same issuer and serial), and keeps only certificates valid for that exact name. (A certificate that covers a subdomain only through a wildcard is not in the exact-match result, so certcadence also asks crt.sh for `*.<parent>` unless the parent is a bare TLD; Cert Spotter matches wildcards itself.) If the newest one has expired (crt.sh returns the oldest rows of big result sets), it also asks for the currently valid certificates. If crt.sh still fails or shows no current certificate, it asks [SSLMate Cert Spotter](https://sslmate.com/help/reference/ct_search_api_v1) (`api.certspotter.com`, at most 5 pages per domain) and merges both lists, deduplicated by issuer and serial number. Cert Spotter lists only *unexpired* issuances, so it repairs the current part of a truncated history, not the old part.
2. **Series.** Certificates valid for the domain are grouped by issuer organisation (not by exact name set: crt.sh lists only the names matching the query, Cert Spotter all of them, and names change across renewals). The series used is the one holding the certificate the server serves now (matched by serial), else the newest one. Issuances less than max(7 days, 10% of the lifetime) after the previous one (at most half the lifetime) form one renewal event (parallel certificates per server or name set, staged rollouts); a steady stream of parallel certificates is one long event, so no short cadence is read from it. Renewal intervals are the days between consecutive events; history before the last gap over 400 days (missing data or a lapse) is dropped; the last 8 count.
3. **Live certificate.** A TLS connection to port 443 reads the deployed certificate, which wins over CT for issuer and lifetime.
4. **Automation guess** (first rule that matches):
   - lifetime >= 180 days: **manual** (no ACME default is that long);
   - median interval > 85% of lifetime: **manual** (renewed at or after expiry; ACME clients renew at about two thirds; exactly 85% still counts as on time);
   - 3+ intervals with median absolute deviation > 25% of the median: **manual** (irregular);
   - lifetime <= 100 days with at least one renewal: **ACME-like**;
   - otherwise **unknown**.
5. **Verdict.**
   - Manual: cadence = the shorter of median interval and lifetime. The first cap (CA/B Forum, plus Let's Encrypt's if the issuer is Let's Encrypt) shorter than the cadence breaks it; a cadence equal to a cap still fits. `AT RISK on` = the expected first renewal under that cap: the expected next renewal (current certificate's issuance + median interval, at the latest its expiry) if it falls on or after the cap's date, else the first projected renewal on or after it (issuance + k × cadence, smallest k; the renewals before the cap still fit the earlier caps). The date can lie in the past when a renewal is overdue.
   - ACME-like: `READY`, with a note naming the first cap shorter than a *fixed* renewal timer of the same length (cron every 60 days, `--days`). Clients that use ARI or renew at a fraction of the lifetime adapt.
   - Not enough data, or no certificate valid today (CT history expired only and no live certificate): `UNKNOWN`.

### Limits

What it does not do: it is not an expiry monitor and sends no alerts (run it on a schedule, for example with the Action); it does not inspect how you deploy; it has no offline mode (the unit tests are offline, the tool needs crt.sh or Cert Spotter and a TLS connection to the domain; CT answers are cached for 24 hours).

- **CT shows issuance, not deployment.** A certificate can be issued automatically and still be copied to a load balancer by hand. A newer certificate in CT than the one served is flagged.
- **Automated is not the same as short.** Some CAs automate long-lived certificates (ACME with a commercial CA, or a CLM tool). certcadence calls those manual because their cadence still breaks under the caps. Read the rule line.
- **crt.sh** is a free community service. It is sometimes down (502), lags behind the logs (the live certificate is then "not in crt.sh results"), and truncates very large result sets (big organizations with thousands of subdomains). Then the verdict is based on less data, often `UNKNOWN`. Failures are retried three times with backoff (a 429 honors `Retry-After` up to 60 s, a longer wait gives up); Cert Spotter's free tier allows about 100 unauthenticated requests per hour and may change without notice; the tool never fails a run because crt.sh is down or returns malformed data (that domain becomes `UNKNOWN`).
- **One port, one address.** Only port 443 of the first reachable address (at most 4 are tried) is checked; SNI-based or geo-split deployments may serve other certificates.
- **30 s per domain.** DNS, every address tried and the TLS handshake share one 30-second deadline (10 s per connect or handshake); a slower host gets a "TLS connect failed" or "DNS lookup failed" note.
- **Public addresses only.** Without `--allow-private` the live check refuses a host if any address it resolves to is not a global IPv4 address or global unicast IPv6 (2000::/3); 6to4, Teredo, local-use NAT64 and multicast are refused, and well-known NAT64 (64:ff9b::/96) is checked by its embedded IPv4 address.
- **Wildcards.** A wildcard certificate is attributed to every name it covers; query the names you serve.
- **IDNA.** Internationalized names are converted with Python's built-in IDNA 2003 codec, which differs from IDNA 2008 for a few characters (for example `ß`).

## Privacy

Queries go to three places only: crt.sh and/or api.certspotter.com (the domain name and the wildcard of its parent, `*.<parent>`; Cert Spotter only when crt.sh fails or looks truncated, or with `--source certspotter|both`) and the domain itself (a TLS handshake on port 443). A redirect is followed only to https on the same host; any other redirect is refused. Nothing else is contacted, nothing is uploaded, no telemetry. The public-address rule covers the live check only: every name you pass, an internal hostname included, is sent to the CT services. CT responses are cached for 24 hours in `~/.cache/certcadence` (or `$XDG_CACHE_HOME/certcadence`); delete that folder to clear it. The HTML report has no scripts and loads nothing from the network.

Requests to crt.sh and Cert Spotter are spaced at least 3 seconds apart.

## Feedback

Wrong verdicts, missing cases, CT source problems: open an issue at https://github.com/basartuncay/certcadence/issues (include the domain and the rule line; nothing is tracked).

If certcadence was useful to you, a ⭐ on GitHub helps others find it.

## Development

```sh
python3 -m unittest -v      # offline, uses fixtures in tests/fixtures
```

## License

MIT, see [LICENSE](LICENSE).
