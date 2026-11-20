import argparse
import json
import sys
from datetime import date, datetime, timedelta, timezone

from . import _serial, analyze, normalize_domain, parse_ct
from . import net, report


def main(argv=None):
    p = argparse.ArgumentParser(prog="certcadence", description=(
        "Infer how each domain renews its TLS certificate (Certificate Transparency via crt.sh and Cert Spotter + the live cert) "
        "and when the shrinking validity caps break that cadence."))
    p.add_argument("domains", nargs="*", help="bare hostnames, e.g. example.com")
    p.add_argument("--file", help="file with one domain per line (# comments allowed)")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--html", metavar="OUT", help="also write a static HTML report")
    p.add_argument("--today", type=date.fromisoformat, default=datetime.now(timezone.utc).date(),
                   help="evaluate as of this date (YYYY-MM-DD)")
    p.add_argument("--fail-within", type=int, metavar="DAYS",
                   help="exit 1 if any domain is at risk on or before today + DAYS")
    p.add_argument("--source", choices=["auto", "crtsh", "certspotter", "both"], default="auto",
                   help="CT source: auto = crt.sh, plus Cert Spotter when crt.sh fails, shows no current certificate or lacks the live one")
    p.add_argument("--allow-private", action="store_true", help="allow IPs and hosts resolving to private addresses")
    a = p.parse_args(argv)

    raw = list(a.domains)
    if a.file:
        try:
            with open(a.file, encoding="utf-8") as f:
                raw += [ln.split("#")[0].strip() for ln in f]
        except (OSError, UnicodeDecodeError) as e:
            p.error(f"--file: {e}")
    try:
        domains = list(dict.fromkeys(normalize_domain(d, a.allow_private) for d in raw if d.strip()))
    except ValueError as e:
        p.error(str(e))
    if not domains:
        p.error("give at least one domain")

    results = []
    for d in domains:
        certs, errs = [], []
        rows = []
        live = net.fetch_live(d, a.allow_private)
        if a.source in ("auto", "crtsh", "both"):
            try:
                rows = net.fetch_ct(d)
                certs = parse_ct(rows, d)
                # crt.sh caps big result sets and returns the oldest rows; then ask for the valid certs as well.
                if not certs or certs[-1]["not_after"].date() < a.today:
                    try:
                        rows += net.fetch_ct(d, current_only=True)
                        certs = parse_ct(rows, d)
                    except net.CTUnavailable as e:
                        errs.append(f"current certificates: {e}")
            except net.CTUnavailable as e:
                errs.append(str(e))
        # Cert Spotter lists unexpired issuances only: it fills in what a truncated or failed crt.sh lacks,
        # or a live certificate (matched by serial) that crt.sh does not list.
        stale = not certs or certs[-1]["not_after"].date() < a.today
        missing = bool(live.get("serial")) and all(c["serial"] != _serial(live["serial"]) for c in certs)
        if a.source in ("certspotter", "both") or (a.source == "auto" and (stale or missing)):
            try:
                certs = parse_ct(rows + net.fetch_certspotter(d), d)
                if a.source == "auto" and certs and certs[-1]["not_after"].date() >= a.today:
                    errs = []  # the fallback found current certificates: the crt.sh trouble no longer matters
            except net.CTUnavailable as e:
                errs.append(str(e))
        results.append(analyze(d, certs, live, a.today, "; ".join(errs) or None))

    print(json.dumps(results, indent=2) if a.json else report.text(results, a.today))
    if a.html:
        try:
            with open(a.html, "w", encoding="utf-8") as f:
                f.write(report.html(results, a.today))
        except OSError as e:
            p.error(f"--html: {e}")
    if a.fail_within is not None:
        if all(r["verdict"] == "unknown" for r in results):
            print("warning: no domain could be checked; --fail-within has nothing to judge", file=sys.stderr)
        limit = (a.today + timedelta(days=a.fail_within)).isoformat()
        late = [r["domain"] for r in results if r["verdict"] == "at_risk" and r["at_risk_on"] <= limit]
        if late:
            print(f"at risk within {a.fail_within} days: {', '.join(late)}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
