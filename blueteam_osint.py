#!/usr/bin/env python3
"""
Blue Team OSINT Recon Tool
===========================
Defensive reconnaissance tool for security teams to monitor their own
organization's external exposure. Uses only public, passive data sources
(no active scanning of third-party infrastructure).

Accepts domains, URLs, and IP addresses as targets.

Modules:
  1. Subdomain enumeration  - Certificate Transparency logs (crt.sh)
  2. DNS exposure check     - A/AAAA/MX/TXT/NS records, SPF/DMARC presence
  3. Breach exposure check  - Have I Been Pwned API (requires your own API key)
  4. WHOIS summary          - Domain registration info / IP WHOIS
  5. Exposed hosts/services - Shodan (requires your own API key)
  6. Leaked secrets on GitHub - code search for your domain (requires a GitHub token)
  7. Typosquat detection     - common permutations of your domain, checked for registration
  8. TLS certificate check   - expiry, issuer, and hostname mismatch on your own cert
  9. Wayback Machine history - snapshot count/dates, useful for spotting old exposed pages
 10. IP reputation            - AbuseIPDB check on hosts found via DNS/Shodan (requires API key)
 11. VirusTotal intel         - reputation, categories, detected malicious URLs/files (requires API key)
 12. Employee footprint       - generates targeted search-engine dorks for employee/phishing-surface recon (no scraping, no ToS violations)
 13. Change detection & alert - diff against a previous report.json and optionally POST new findings to a webhook (Slack/Teams/generic)

Usage:
  python blueteam_osint.py --domain example.com
  python blueteam_osint.py --domain https://example.com
  python blueteam_osint.py --domain 93.184.216.34
  python blueteam_osint.py --domain example.com --hibp-key YOUR_KEY --email user@example.com
  python blueteam_osint.py --domain example.com --shodan-key YOUR_KEY
  python blueteam_osint.py --domain example.com --github-token YOUR_TOKEN
  python blueteam_osint.py --domain example.com --typosquat --wayback --tls-check
  python blueteam_osint.py --domain example.com --abuseipdb-key YOUR_KEY
  python blueteam_osint.py --domain example.com --vt-key YOUR_KEY
  python blueteam_osint.py --domain example.com --company-name "Example Corp" --employee-recon
  python blueteam_osint.py --domain example.com --output report.json --html-output report.html --compare-previous old_report.json --webhook https://hooks.slack.com/...

For scheduled scanning, run this from cron/Task Scheduler pointing --compare-previous
at yesterday's --output file; only genuinely new findings will trigger --webhook alerts.
See the bottom of this file for an example cron line.

Requires: pip install requests dnspython python-whois
"""

from blueosint.cli import main

if __name__ == "__main__":
    main()
