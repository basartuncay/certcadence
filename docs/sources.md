# Sources and kill check (2026-11-20)

## Validity caps (primary sources)

### CA/Browser Forum ballot SC-081v3
- Ballot page: https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/
  - Passed. Voting closed 2025-04-11; certificate issuers 25 yes, 0 no, 5 abstain; consumers 4 yes.
  - Summary on the page: "Eventual reduction of maximum validity period from 398 days to 47 days".
- Rule text, TLS Baseline Requirements section 6.3.2 (https://github.com/cabforum/servercert/blob/main/docs/BR.md, read 2026-11-20):

| Issued on or after | Issued before | Max validity (MUST NOT exceed) | SHOULD NOT exceed |
|---|---|---|---|
| | 2026-03-15 | 398 days | 397 days |
| 2026-03-15 | 2027-03-15 | 200 days | 199 days |
| 2027-03-15 | 2029-03-15 | 100 days | 99 days |
| 2029-03-15 | | 47 days | 46 days |

  - Quote (BR 6.3.2): "MUST NOT have a Validity Period greater than 47 days."
  - The cap depends on the **issuance date** of the certificate. Certificates already issued are not revoked.
  - Domain validation data reuse shrinks in step: 200 days (2026-03-15), 100 days (2027-03-15), 10 days (2029-03-15).

### Let's Encrypt
- "64-Day Certificate Lifetimes Coming Feb 2027", 2026-10-07: https://letsencrypt.org/2026/10/07/64-day-certs
  - 2027-02-10: default lifetime becomes 64 days. Quote: "all Let's Encrypt subscribers will move to certificates with 64 day lifetimes".
  - Staging issues 64-day certs from 2026-10-14. Last 90-day cert expected to expire 2027-05-11.
  - Authorization reuse: 30 days to 10 days.
  - Advice: use ARI, or "renew at approximately ⅔ of the lifetime instead"; search cron jobs and runbooks for 83, 80, 60.
- "Decreasing Certificate Lifetimes to 45 Days", 2025-12-02: https://letsencrypt.org/2025/12/02/from-90-to-45.html
  - 2026-05-13: opt-in `tlsserver` profile issues 45-day certs.
  - 2027-02-10: `classic` (default) profile issues 64-day certs, 10-day authorization reuse.
  - 2028-02-16: `classic` profile issues 45-day certs, 7-hour authorization reuse. Quote: "issue 45-day certificates with a 7 hour authorization reuse period."

The research note's dates (200 / 100 / 47 days on 2026-03-15 / 2027-03-15 / 2029-03-15; LE 64 days on 2027-02-10) match the primary sources.

## Certificate Transparency sources

- crt.sh (https://crt.sh): free community search, JSON via `?q=<domain>&output=json`; truncates large result sets.
- SSLMate Cert Spotter, Certificate Transparency Search API v1 (https://sslmate.com/help/reference/ct_search_api_v1, read 2026-11-20):
  - `GET https://api.certspotter.com/v1/issuances?domain=<d>`; "list all unexpired certificate issuances for a domain" (expired ones are not returned).
  - Parameters used: `include_subdomains=false`, `match_wildcards=true`, repeated `expand=` (`dns_names`, `issuer`, `cert_der`). Pagination: "take the `id` field of the last issuance and pass it to the `after` parameter ... Repeat until an empty response is returned."
  - Fields used: `id`, `dns_names`, `issuer.name` (RFC 2253 DN), `not_before`, `not_after` (RFC 3339), `cert_der` (base64 DER; the API has no serial field, so the serial is read from the DER).
  - Rate limits: "You can make a limited number of unauthenticated 'List Issuances for a Domain' queries per hour, for personal or evaluation purposes" and they ask production users to sign up for a key; responses carry `x-ratelimit-limit: 100`; error code `rate_limited`; an empty page carries `Retry-After`. Terms: "SSLMate may discontinue, alter, or restrict functionality for free tier users at any time without notice." Terms of Service: https://sslmate.com/terms. certcadence sends no key, spaces requests 3 s apart, reads at most 5 pages per domain and gives up on a `Retry-After` over 60 s.

## Kill check: does a free tool already do "list my domains -> which are renewed by hand / will break when the cap drops"?

Searched (WebSearch, WebFetch; ~30 min): GitHub/web for 47-day readiness tools, CT-history renewal analysis, crt.sh-based tools.

| Tool | Free? | What it does | Infers manual vs automated renewal from history? |
|---|---|---|---|
| Palo Alto Networks "47-Day Validity Readiness" dashboard (ex-Venafi/CyberArk CLM) | No, enterprise CLM | Readiness dashboard over an inventory discovered by their agents/scanners | Not documented publicly; paid |
| Red Sift Certificates Lite | Yes | Expiry monitoring, daily port-443 scan, CT alerts | No (page mentions no automation detection or cap warnings) |
| cappy-dev/ssl-cert-checker, 14ten/certcheck, rzippert/letsrenew | Yes (OSS) | Expiry / remaining-validity checks on a host list | No: they look at one live cert, not renewal cadence |
| crt.sh, ctlogs.dev, Inventive HQ CT lookup, Cert Spotter | Yes (lookups) | Raw CT search | No: raw data, no cadence or cap verdict |
| CA vendor guides (DigiCert, Sectigo, Entrust, CyberArk, Infisical) | Content | Checklists, sell CLM | No |

Verdict: **not killed.** Nothing free found that takes a domain list, reads issuance history from CT, infers the renewal cadence, and says which cap date breaks it. Closest are expiry monitors (one live cert, no cadence) and paid CLM dashboards. Caveat: search-only check, not exhaustive; a paid CLM product or an unindexed repo may do it.

Name check (2026-11-20): `certcadence` not on npm (`{"error":"Not found"}`) or PyPI (404).

## CT source quirk (2026-11-20)
crt.sh `name_value` lists only the names matching the query; Cert Spotter `dns_names` lists the full SAN set. Never compare SAN sets across the two sources (root cause of the kit.edu UNKNOWN, see docs/qa/kit-edu-series.md).
