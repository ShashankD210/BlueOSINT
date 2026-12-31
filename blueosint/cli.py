import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import urlparse

from .scanner import (
    enumerate_subdomains,
    check_dns_exposure,
    check_breach_exposure,
    check_whois,
    check_shodan_exposure,
    check_github_leaks,
    check_typosquats_detailed,
    check_tls_certificate,
    check_wayback_history,
    check_ip_reputation,
    check_virustotal,
    generate_employee_recon_dorks,
    parse_target,
)
from .report import diff_reports, send_webhook_alert, generate_html_report
from .risk import assess_risk
from .sarif import write_sarif


class JsonLogFormatter(logging.Formatter):
    """One JSON object per log event for log aggregation systems."""
    def format(self, record):
        import logging
        payload = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser(
        description="Blue Team OSINT Recon Tool - passive exposure monitoring for your own domain, URL, or IP"
    )
    parser.add_argument("--domain", required=True, help="Your organization's domain, URL, or IP address, e.g. example.com, https://example.com, 93.184.216.34")
    parser.add_argument("--email", help="Email address to check for breach exposure")
    parser.add_argument("--company-name", help="Company display name (used for employee-recon dork generation)")
    parser.add_argument("--employee-recon", action="store_true", help="Generate employee/phishing-surface search dorks")
    parser.add_argument("--typosquat", action="store_true", help="Check for registered typosquat domains")
    parser.add_argument("--tls-check", action="store_true", help="Inspect the target's TLS certificate")
    parser.add_argument("--wayback", action="store_true", help="Check Wayback Machine snapshot history")
    parser.add_argument("--compare-previous", help="Path to a previous report.json to diff against")
    parser.add_argument("--webhook", default=os.getenv("BLUEOSINT_WEBHOOK_URL"), help="Webhook URL (or set BLUEOSINT_WEBHOOK_URL)")
    parser.add_argument("--skip-subdomains", action="store_true", help="Skip subdomain enumeration")
    parser.add_argument("--skip-dns", action="store_true", help="Skip DNS exposure check")
    parser.add_argument("--skip-whois", action="store_true", help="Skip WHOIS lookup")
    parser.add_argument("--output", help="Write full JSON report to this file")
    parser.add_argument("--html-output", help="Write self-contained HTML report to this file")
    parser.add_argument("--sarif-output", help="Write SARIF 2.1.0 findings for GitHub code scanning")
    parser.add_argument("--history", help="Append a compact scan summary to this JSONL history file")
    parser.add_argument("--workers", type=int, default=1, choices=range(1, 9),
                        metavar="1-8", help="Concurrent AbuseIPDB lookups (default: 1; respect provider rate limits)")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("--log-format", choices=("text", "json"), default="text",
                        help="Log format (default: text; json for structured log ingestion)")
    args = parser.parse_args()
    handler = logging.StreamHandler()
    if args.log_format == "json":
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        handlers=[handler], force=True)
    args.hibp_key = os.getenv("BLUEOSINT_HIBP_API_KEY")
    args.shodan_key = os.getenv("BLUEOSINT_SHODAN_API_KEY")
    args.github_token = os.getenv("BLUEOSINT_GITHUB_TOKEN")
    args.abuseipdb_key = os.getenv("BLUEOSINT_ABUSEIPDB_API_KEY")
    args.vt_key = os.getenv("BLUEOSINT_VIRUSTOTAL_API_KEY")

    try:
        target_kind, target = parse_target(args.domain)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"[*] Target parsed as {target_kind}: {target}")

    report = {
        "target": target,
        "target_type": target_kind,
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }

    if target_kind == "ip":
        args.skip_subdomains = True
        args.skip_dns = True
        args.wayback = True
        args.typosquat = False
        args.employee_recon = False

    if not args.skip_subdomains:
        report["subdomains"] = enumerate_subdomains(target)
        print(f"    -> Found {len(report['subdomains'])} subdomain(s)\n")

    if not args.skip_dns:
        report["dns"] = check_dns_exposure(target)
        print(f"    -> SPF present: {report['dns'].get('SPF_present')}, "
              f"DMARC present: {report['dns'].get('DMARC_present')}\n")

    if not args.skip_whois:
        report["whois"] = check_whois(target)
        print()

    if args.email:
        if not args.hibp_key:
            print("[!] --email given but BLUEOSINT_HIBP_API_KEY missing; skipping breach check.\n")
        else:
            report["breach_check"] = {
                "email": args.email,
                "breaches": check_breach_exposure(args.email, args.hibp_key)
            }
            print()

    if args.shodan_key:
        report["shodan"] = check_shodan_exposure(target, args.shodan_key, is_ip=(target_kind == "ip"))
        print()

    if args.github_token and target_kind == "domain":
        report["github_leaks"] = check_github_leaks(target, args.github_token)
        print()

    if args.typosquat and target_kind == "domain":
        report["typosquat_scan"] = check_typosquats_detailed(target)
        report["typosquats"] = report["typosquat_scan"]["registered"]
        scan = report["typosquat_scan"]
        print(f"    -> {len(scan['registered'])} registered candidate(s), "
              f"{len(scan['unknown'])} unknown, {len(scan['no_records'])} with no records\n")

    if args.tls_check:
        report["tls"] = check_tls_certificate(target)
        print()

    if args.wayback and target_kind == "domain":
        report["wayback"] = check_wayback_history(target)
        print()

    if args.abuseipdb_key:
        ip_pool = set()
        if target_kind == "ip":
            ip_pool.add(target)
        if "dns" in report:
            ip_pool.update(report["dns"].get("A", []))
        if "shodan" in report and report["shodan"]:
            ip_pool.update(h["ip"] for h in report["shodan"] if h.get("ip"))
        if ip_pool:
            report["ip_reputation"] = check_ip_reputation(sorted(ip_pool), args.abuseipdb_key, max_workers=args.workers)
        else:
            print("[!] No IPs discovered yet to check reputation for.\n")
        print()

    if args.vt_key:
        report["virustotal"] = check_virustotal(target, args.vt_key, is_ip=(target_kind == "ip"))
        print()

    if args.employee_recon and target_kind == "domain":
        report["employee_recon"] = generate_employee_recon_dorks(target, args.company_name)
        print()

    report["risk_assessment"] = assess_risk(report)

    # Print summary
    print("=" * 60)
    print(f"SUMMARY REPORT: {target}")
    print("=" * 60)
    if "subdomains" in report:
        print(f"Subdomains discovered: {len(report['subdomains'])}")
    if "dns" in report:
        dns_r = report["dns"]
        print(f"A records: {len(dns_r.get('A', []))} | MX records: {len(dns_r.get('MX', []))}")
        print(f"SPF configured: {dns_r.get('SPF_present')}")
        print(f"DMARC configured: {dns_r.get('DMARC_present')}")
        if dns_r.get("SPF_present") is False:
            print("  [RISK] No SPF record - domain is spoofable for email.")
        elif dns_r.get("SPF_present") is None:
            print("  [INFO] SPF status unknown because DNS lookup did not complete.")
        if dns_r.get("DMARC_present") is False:
            print("  [RISK] No DMARC record - spoofed mail won't be reported/rejected.")
        elif dns_r.get("DMARC_present") is None:
            print("  [INFO] DMARC status unknown because DNS lookup did not complete.")
    if "breach_check" in report:
        breaches = report["breach_check"]["breaches"]
        if breaches:
            print(f"Breaches found for {args.email}: {len(breaches)}")
            for b in breaches:
                print(f"  - {b.get('Name')} ({b.get('BreachDate')})")
        elif breaches is not None:
            print(f"No breaches found for {args.email}")
    if "shodan" in report and report["shodan"] is not None:
        print(f"Shodan-indexed exposed services: {len(report['shodan'])}")
        for h in report["shodan"][:5]:
            print(f"  - {h['ip']}:{h['port']} ({h.get('product')})")
    if "github_leaks" in report and report["github_leaks"] is not None:
        print(f"Potential leaked-secret hits on GitHub: {len(report['github_leaks'])}")
        for g in report["github_leaks"][:5]:
            print(f"  - [{g['keyword']}] {g['repo']}/{g['path']}")
    if "typosquats" in report:
        print(f"Registered typosquat domains: {len(report['typosquats'])}")
        for t in report["typosquats"][:5]:
            print(f"  - {t}")
        if len(report["typosquats"]) > 0:
            print("  [RISK] Registered look-alike domains can be used for phishing.")
    if "tls" in report and report["tls"]:
        tls = report["tls"]
        print(f"TLS status: {tls.get('status', 'unknown')}")
        if tls.get("issuer") or tls.get("expires"):
            print(f"TLS cert issuer: {tls.get('issuer')} | expires in {tls.get('days_until_expiry')} day(s)")
        if tls.get("days_until_expiry") is not None and tls["days_until_expiry"] < 30:
            print("  [RISK] TLS certificate expires within 30 days.")
        if tls.get("hostname_covered") is False:
            print("  [RISK] Certificate does not cover this hostname.")
        if tls.get("diagnostic"):
            print(f"  [INFO] TLS diagnostic: {tls['diagnostic']}")
    if "wayback" in report and report["wayback"]:
        print(f"Wayback Machine snapshots: {report['wayback'].get('snapshot_count')}")
    if "ip_reputation" in report and report["ip_reputation"]:
        flagged = [r for r in report["ip_reputation"] if (r.get("abuse_score") or 0) > 25]
        incomplete = [r for r in report["ip_reputation"] if r.get("status") not in (None, "ok")]
        print(f"IPs checked for reputation: {len(report['ip_reputation'])} | "
              f"flagged (score>25): {len(flagged)} | incomplete: {len(incomplete)}")
        for f in flagged:
            print(f"  [RISK] {f['ip']} abuse score {f['abuse_score']} ({f.get('total_reports')} reports)")
    if "virustotal" in report and report["virustotal"]:
        vt = report["virustotal"]
        if vt.get("found"):
            print(f"VirusTotal reputation score: {vt.get('reputation')} | malicious votes: {vt.get('malicious_votes')}")
            if vt.get("malicious_votes", 0) > 0:
                print("  [RISK] VirusTotal vendors have flagged this target as malicious.")
        else:
            print("VirusTotal: no data on file for this target")
    if "employee_recon" in report:
        print(f"Employee-recon search dorks generated: {len(report['employee_recon']['queries'])} (run manually, see report)")
    print("=" * 60)

    print("Risk score: " + str(report["risk_assessment"]["score"]) + "/100 (" +
          report["risk_assessment"]["severity"] + ")")

    if args.compare_previous:
        try:
            with open(args.compare_previous) as f:
                old_report = json.load(f)
            changes = diff_reports(old_report, report)
            report["changes"] = changes
            print("\n" + "=" * 60)
            print("CHANGE DETECTION vs previous report")
            print("=" * 60)
            if changes["has_new_findings"]:
                for key in ["new_subdomains", "new_breaches", "new_shodan_services", "new_github_leaks", "new_typosquats"]:
                    if changes[key]:
                        print(f"{key}: {len(changes[key])}")
                if args.webhook:
                    send_webhook_alert(args.webhook, target, changes)
            else:
                print("No new findings since previous report.")
        except FileNotFoundError:
            print(f"[!] --compare-previous file not found: {args.compare_previous}")
        except json.JSONDecodeError:
            print(f"[!] --compare-previous file is not valid JSON: {args.compare_previous}")

    if args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\nFull report written to {args.output}")

    if args.html_output:
        generate_html_report(report, args.html_output)

    if args.sarif_output:
        write_sarif(report, args.sarif_output)
        print(f"SARIF findings written to {args.sarif_output}")

    if args.history:
        history_entry = {
            "target": target,
            "generated_at": report["generated_at"],
            "risk_score": report["risk_assessment"]["score"],
            "severity": report["risk_assessment"]["severity"],
            "finding_count": len(report["risk_assessment"]["signals"]),
        }
        with open(args.history, "a", encoding="utf-8") as history_file:
            history_file.write(json.dumps(history_entry) + "\n")
        print(f"Scan history appended to {args.history}")


if __name__ == "__main__":
    main()
