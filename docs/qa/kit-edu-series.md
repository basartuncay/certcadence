# kit.edu: "only one certificate in the series" (2026-11-20)

## Symptom
`python3 -m certcadence kit.edu` gave `unknown` / "only one certificate in the series: too little history",
although CT has 6 certs for kit.edu and the live cert (Let's Encrypt, serial 06c2d6..., 2026-10-30 -> 2027-01-28)
is a 90-day ACME cert renewed after 60 days.

## Root cause
`analyze()` built the series as "same issuer organisation **and exact same SAN set** as the anchor".
The SAN sets of two consecutive renewals came from different sources and are not comparable:

| serial | source that won the dedupe | names |
|---|---|---|
| 06a478... (2026-08-31) | crt.sh `&exclude=expired` | 4: only the names matching the query (`kit.edu`, `www.kit.edu`, `www.cio.kit.edu`, `www.hiu.kit.edu`) |
| 06c2d6... (2026-10-30, live) | Cert Spotter (crt.sh lagged) | 18: full SAN list incl. `www.fzk.de`, `www.uni-karlsruhe.de`, ... |

The same 06a478 cert is 18 names in Cert Spotter; crt.sh's `name_value` lists only the identities that match the
search term. `parse_ct` keeps the first row per (org, serial), and crt.sh rows come first, so the 4-name view won.
The anchor (live serial match) therefore had no partner: series = 1 cert, intervals = [].

Ruled out (checked): issuer org mismatch (both `O=Let's Encrypt`, intermediates YR2/YE2 collapse via `_org`),
serial normalisation (live `06C2...` -> `6c2d...` matches), 400-day cutoff (newest cert is 3 weeks old),
same-day filter (gap is 60 days).

Not fully reproducible run-to-run: when the crt.sh `&exclude=expired` call fails, only Cert Spotter rows (18 names
each) are used and the series is correct. The bug shows whenever crt.sh returns the current rows. (UNVERIFIED that
this explains the very first run; the cache file for that query was absent after it.)

## Fix
- Series = certs of the anchor's issuer organisation; `parse_ct(rows, domain)` already keeps only certs valid for
  the queried name. Exact SAN sets are no longer compared (they also change legitimately across renewals).
- Because grouping is wider, history before the last gap > 400 days is dropped (it was already excluded from
  intervals, but certs on both sides of the gap still formed intervals): kit.edu's 2019 LE certs (2-day reissue)
  no longer count.
- Regression test `test_kit_edu_series_spans_sources_and_san_changes` on real rows `tests/fixtures/kit_edu.json`
  (crt.sh + crt.sh current + Cert Spotter rows covering kit.edu, public CT data). Fails before, passes after.

## Verdicts after the fix (2026-11-20, live network)
| domain | before | after |
|---|---|---|
| kit.edu | unknown, [] | ready, acme-like, [60] |
| letsencrypt.org | ready, acme-like, [59] | same |
| python.org | at_risk 2026-11-16, manual, [307, 307] | at_risk 2026-11-16, manual, [314, 307, 307] |
| example.com | ready, acme-like, [58, 107, 59, 59] | same |

## Known limits / follow-ups
- A domain served by several independent cert lines from one CA (e.g. per-server certs) now merges into one series;
  short gaps there could read as "irregular" -> manual. Not seen in the four domains above.
- python.org: `at_risk_on` 2026-11-16 is before today (expected renewal already passed, cert valid to 2027-02-14).
  Separate question, not changed here.
- Per-server cert lines (first item): fixed later the same day, issuances close together now form one renewal event (see docs/study-de-universities-2026-11.md, Corrections).
