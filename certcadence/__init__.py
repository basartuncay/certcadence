"""certcadence: will your TLS renewals survive the shrinking certificate lifetime caps?

Pure analysis lives here (no network); fetching is in certcadence.net.
"""
import ipaddress
import math
import re
import statistics
from datetime import date, datetime, timedelta, timezone

__version__ = "0.1.0"

# TLS Baseline Requirements 6.3.2 (CA/B Forum ballot SC-081v3). Before 2026-03-15 the cap was 398 days.
CABF_CAPS = [
    (date(2026, 3, 15), 200, "CA/B Forum SC-081"),
    (date(2027, 3, 15), 100, "CA/B Forum SC-081"),
    (date(2029, 3, 15), 47, "CA/B Forum SC-081"),
]
# Let's Encrypt default (classic profile) lifetime, see docs/sources.md.
LE_CAPS = [
    (date(2027, 2, 10), 64, "Let's Encrypt default"),
    (date(2028, 2, 16), 45, "Let's Encrypt default"),
]

_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")  # used with fullmatch: "$" would let a trailing "\n" through


def normalize_domain(raw, allow_private=False):
    """Return the ASCII (IDNA) form of a bare hostname, or raise ValueError.

    Trust boundary: the result goes into the crt.sh query and a TLS connect, so
    anything that is not a plain hostname (URL, port, path, wildcard, query) is refused.
    """
    s = raw.strip().rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        ip = None
    if ip is not None:
        if allow_private:
            return str(ip)
        raise ValueError(f"{raw!r}: IP addresses are refused (use --allow-private)")
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError(f"{raw!r} is not a valid domain name") from None
    labels = s.split(".")
    numeric_tld = labels[-1].isdigit() or labels[-1].startswith("0x")  # "127.1", "0x7f.1": IPv4 shorthand, never a TLD
    if len(s) > 253 or len(labels) < 2 or numeric_tld or not all(_LABEL.fullmatch(x) for x in labels):
        raise ValueError(f"{raw!r} is not a domain name (give a bare hostname: no URL, port, path or wildcard)")
    return s


def _dt(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)


def _org(issuer_name):
    # crt.sh quotes a comma in a value (O="DigiCert, Inc."), Cert Spotter escapes it (O=DigiCert\, Inc.): same org.
    m = re.search(r'(?:^|,\s*)O=(?:"([^"]*)"|((?:\\.|[^,\\])*))', issuer_name or "")
    org = (m.group(1) or re.sub(r"\\(.)", r"\1", m.group(2) or "")) if m else ""
    return org.strip() or (issuer_name or "unknown")


def _serial(s):
    return (s or "").replace(":", "").lower().lstrip("0")


def covers(names, domain):
    """True if a certificate with these SANs is valid for domain (exact or one-level wildcard)."""
    return domain in names or ("." in domain and "*." + domain.split(".", 1)[1] in names)


def parse_ct(entries, domain=None):
    """crt.sh JSON rows (or Cert Spotter rows in the same shape) -> unique certs by issuer + serial, oldest first.

    crt.sh's q= search also returns subdomain certs, so with domain given only certs valid for it are kept.
    """
    seen = {}
    for e in entries:
        if not isinstance(e, dict):
            continue
        try:
            key = (_org(e.get("issuer_name")), _serial(e.get("serial_number")))
            if key in seen:
                continue
            names = frozenset(n.strip().lower() for n in str(e.get("name_value") or "").split("\n") if n.strip())
            if domain and not covers(names, domain):
                continue
            seen[key] = {"issuer": _org(e.get("issuer_name")), "names": names, "serial": key[1],
                         "not_before": _dt(e["not_before"]), "not_after": _dt(e["not_after"])}
        except (AttributeError, KeyError, TypeError, ValueError):
            continue  # skip malformed rows rather than fail the whole domain
    return sorted(seen.values(), key=lambda c: c["not_before"])


def lifetime_days(c):
    return round((c["not_after"] - c["not_before"]).total_seconds() / 86400)


def caps_for(issuer):
    return sorted(CABF_CAPS + (LE_CAPS if "let's encrypt" in (issuer or "").lower() else []))


def classify(lifetime, intervals):
    """(automation, reason). intervals are days between consecutive issuances of one series."""
    m = statistics.median(intervals) if intervals else None
    if lifetime >= 180:
        return "manual", f"{lifetime}-day certificates: longer than any ACME default (<= 100 days)"
    if m is not None and m * 20 > 17 * lifetime:  # > 85% of lifetime; exactly 85% still counts as on time
        return "manual", f"renewed every ~{m:g} days on {lifetime}-day certs: at or after expiry, not at ~2/3 of lifetime"
    if len(intervals) >= 3 and statistics.median(abs(x - m) for x in intervals) > 0.25 * m:
        return "manual", f"irregular renewal gaps {intervals}"
    if lifetime <= 100 and intervals:
        return "acme-like", f"{lifetime}-day certs renewed every ~{m:g} days"
    if intervals:
        return "unknown", f"{lifetime}-day certs: neither an ACME default nor a long-lived manual cert"
    return "unknown", "only one certificate in the series: too little history"


def analyze(domain, certs, live, today, ct_error=None):
    """Verdict for one domain. certs: parse_ct() output; live: net.fetch_live() output or None."""
    live = live or {}
    r = {"domain": domain, "certs_seen": len(certs), "ct_error": ct_error, "notes": [],
         "live": {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in live.items()}}
    # The series is the issuer group of the deployed cert if CT has it, else the newest one. Not the exact name set:
    # crt.sh lists only the SANs matching the query, Cert Spotter all of them, and SANs change across renewals.
    # parse_ct(rows, domain) already keeps only certs valid for the domain.
    anchor = next((c for c in certs if live.get("serial") and c["serial"] == _serial(live["serial"])), None)
    if live.get("not_after") and certs and anchor is None:
        r["notes"].append("live certificate not in crt.sh results (crt.sh can lag behind the CT logs, "
                          "or the certificate covers another name set)")
    if anchor is None and certs:
        # Without a serial match, only the live issuer's certs may describe the live cert's cadence.
        pool = [c for c in certs if c["issuer"] == live["issuer"]] if live.get("not_after") else certs
        anchor = pool[-1] if pool else None
    series = [c for c in certs if anchor and c["issuer"] == anchor["issuer"]]
    if live.get("not_after") and certs and certs[-1]["not_before"] > live["not_before"]:
        r["notes"].append("a newer certificate is in CT than the one deployed")
    current = ({"issuer": live["issuer"], "not_before": live["not_before"], "not_after": live["not_after"]}
               if live.get("not_after") else anchor)
    # No certificate valid today, neither live nor in CT: an expired history says nothing about today's process.
    if current and current["not_after"].date() < today and all(c["not_after"].date() < today for c in certs):
        r["notes"].append(f"newest certificate expired on {current['not_after'].date()}")
        current = None
    if series and (today - series[-1]["not_before"].date()).days > 400:
        r["notes"].append(f"CT history for this issuer ends {series[-1]['not_before'].date()}; "
                          "too old to show the current cadence (crt.sh truncates large result sets)")
        series = []
    # Renewal events: an issuance within max(7 days, 10% of the previous cert's lifetime) of the previous one belongs
    # to the same event (parallel certs per server/SAN set, rollouts over days, reissues). A real renewal of one cert
    # line comes at >= ~60% of the lifetime, far above 10%; 7 days covers a staged rollout of short-lived certs. Linked
    # to the previous issuance (not to the event's first), so a steady stream of parallel certs is one long event
    # (cadence unknown, lifetime counts) instead of a fake cadence equal to the window. At most half the lifetime,
    # so renewals of very short-lived certs (6-day profile) stay apart.
    events = series[:1]
    for a, b in zip(series, series[1:]):
        life_a = lifetime_days(a)
        if (b["not_before"] - a["not_before"]).total_seconds() / 86400 > min(max(7, 0.1 * life_a), life_a / 2):
            events.append(b)
    if len(events) < len(series):
        r["notes"].append(f"{len(series)} certificates of this issuer form {len(events)} renewal events "
                          "(issuances close together count as one)")
    starts = [c["not_before"] for c in events]
    gaps = [(b - a).days for a, b in zip(starts, starts[1:])]
    # A gap over 400 days (longer than any cap) means missing CT data or a lapse: only what follows the last one
    # describes today's cadence.
    intervals = gaps[max((i + 1 for i, d in enumerate(gaps) if d > 400), default=0):][-8:]
    r["intervals"] = intervals
    r["median_renewal_days"] = statistics.median(intervals) if intervals else None
    if current is None:
        r.update(issuer=None, lifetime_days=None, automation="unknown", verdict="unknown", at_risk_on=None,
                 rule="no current certificate (CT empty, unavailable or expired only; live TLS failed)", caps=_caps(CABF_CAPS, None))
        return r
    life = lifetime_days(current)
    auto, why = classify(life, intervals)
    r.update(issuer=current["issuer"], lifetime_days=life, not_after=current["not_after"].date().isoformat(),
             automation=auto, at_risk_on=None)
    caps = caps_for(current["issuer"])
    m = r["median_renewal_days"]
    if auto == "manual":
        if m is not None and life >= 180 and m < life / 2:
            # One cert line is renewed at >= ~60% of its lifetime, so a shorter median on long-lived certs comes from
            # parallel lines further apart than the event window: no cadence, the lifetime counts.
            r["notes"].append(f"median gap {m:g} days is under half the {life}-day lifetime: parallel certificate "
                              "lines, not a renewal cadence; the lifetime counts")
            m = None
        cadence = min(x for x in (m, life) if x)  # a manual process renews at the latest when the cert expires
        hit = next(((d, days, src) for d, days, src in caps if not _fits(cadence, days)), None)
        r["caps"] = _caps(caps, cadence)
        if hit:
            # Expected first renewal: one median interval after the current issuance, at the latest at expiry.
            due = current["not_after"] if m is None else min(current["not_after"], current["not_before"] + timedelta(days=m))
            if due.date() < hit[0]:
                # Renewals before the cap still fit (earlier caps fit the cadence): the first one on or after the cap
                # date is issuance + k * cadence, smallest k.
                k = math.ceil((hit[0] - current["not_before"].date()).days / cadence)
                due = current["not_before"] + timedelta(days=k * cadence)
            r["at_risk_on"] = due.date().isoformat()
            r["verdict"] = "at_risk"
            r["rule"] = (f"manual ({why}); a {cadence:g}-day cadence does not fit the {hit[1]}-day cap "
                         f"({hit[2]}, from {hit[0]}); first renewal under it: {r['at_risk_on']} "
                         f"(first expected renewal on or after the cap date)")
        else:
            r["verdict"] = "ready"
            r["rule"] = f"manual ({why}), but a {cadence:g}-day cadence fits every announced cap"
    elif auto == "acme-like":
        r["verdict"] = "ready"
        r["caps"] = _caps(caps, None)
        r["rule"] = f"ACME-like ({why}); ACME clients that use ARI or renew at ~2/3 of lifetime follow the caps"
        hit = next(((d, days, src) for d, days, src in caps if not _fits(m, days)), None)
        if hit:
            r["notes"].append(f"if renewal runs on a fixed {m:g}-day timer (cron, --days), it breaks with the "
                              f"{hit[1]}-day cap on {hit[0]} ({hit[2]})")
    else:
        r["verdict"] = "unknown"
        r["caps"] = _caps(caps, None)
        r["rule"] = f"{why}; {life}-day lifetime"
    if current["not_after"].date() < today:
        r["notes"].append(f"current certificate expired on {current['not_after'].date()}")
    return r


def _caps(caps, cadence):
    return [{"date": d.isoformat(), "max_days": days, "source": src,
             "fits": None if cadence is None else _fits(cadence, days)} for d, days, src in caps]


def _fits(cadence, cap_days):
    """A renewal every `cadence` days works under a cap of `cap_days` days (equal fits: renewal at expiry)."""
    return cadence <= cap_days
