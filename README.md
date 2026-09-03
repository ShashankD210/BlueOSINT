# BlueOSINT

Blue Team OSINT Recon Tool — passive exposure monitoring for your own domain, URL, or IP address.

## What it does

Queries public, passive data sources to assess external exposure for an organization you own or are authorized to assess. No active scanning of third-party infrastructure.

Supports scanning:
- Domain names: `example.com`
- URLs: `https://example.com`
- IP addresses: `93.184.216.34`

## Project structure

```
BlueOSINT/
├── blueosint/
│   ├── __init__.py
│   ├── cli.py            # argparse + main entry point
│   ├── scanner.py        # all scan modules
│   └── report.py         # HTML generation, diff, webhook
├── templates/
│   └── dashboard.html    # standalone HTML dashboard
├── tests/
│   └── __init__.py
├── blueteam_osint.py     # thin CLI wrapper
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.13+
- `requests`
- `dnspython`
- `python-whois`

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Domain scan
python3 blueteam_osint.py --domain example.com

# URL scan
python3 blueteam_osint.py --domain https://example.com

# IP address scan
python3 blueteam_osint.py --domain 93.184.216.34

# With API keys
python3 blueteam_osint.py --domain example.com --email user@example.com --hibp-key YOUR_KEY
python3 blueteam_osint.py --domain example.com --shodan-key YOUR_KEY
python3 blueteam_osint.py --domain example.com --github-token YOUR_TOKEN
python3 blueteam_osint.py --domain example.com --abuseipdb-key YOUR_KEY
python3 blueteam_osint.py --domain example.com --vt-key YOUR_KEY

# Extra modules
python3 blueteam_osint.py --domain example.com --typosquat --wayback --tls-check
python3 blueteam_osint.py --domain example.com --company-name "Example Corp" --employee-recon

# Generate both JSON and HTML reports
python3 blueteam_osint.py --domain example.com --output report.json --html-output report.html

# Scheduled scan with change detection and webhook alerting
python3 blueteam_osint.py --domain example.com --typosquat --tls-check \
  --wayback --shodan-key $SHODAN_KEY --github-token $GH_TOKEN \
  --output report.json --html-output report.html \
  --compare-previous report_prev.json \
  --webhook $SLACK_WEBHOOK_URL
```

## Modules

1. **Subdomain enumeration** — Certificate Transparency logs (`crt.sh`)
2. **DNS exposure check** — A/AAAA/MX/TXT/NS records, SPF/DMARC presence
3. **Breach exposure check** — Have I Been Pwned API (requires API key)
4. **WHOIS summary** — Domain registration info / IP WHOIS
5. **Exposed hosts/services** — Shodan (requires API key)
6. **Leaked secrets on GitHub** — code search for your domain (requires token)
7. **Typosquat detection** — common permutations checked for registration
8. **TLS certificate check** — expiry, issuer, hostname mismatch
9. **Wayback Machine history** — snapshot count/dates
10. **IP reputation** — AbuseIPDB check on discovered hosts (requires API key)
11. **VirusTotal intel** — reputation, categories, malicious URLs/files (requires API key)
12. **Employee footprint** — targeted search-engine dorks (manual use only)
13. **Change detection & alert** — diff against previous report and POST to webhook

## Output

- `--output report.json` writes a machine-readable JSON report
- `--html-output report.html` writes a self-contained HTML report you can open directly in a browser

Open `templates/dashboard.html` in a browser and paste or load any JSON report to render it visually.

## Scheduled scanning

For cron/Task Scheduler:

```bash
0 6 * * * cd /opt/osint && \
  cp report.json report_prev.json 2>/dev/null; \
  python3 blueteam_osint.py --domain example.com --typosquat --tls-check \
    --wayback --shodan-key $SHODAN_KEY --github-token $GH_TOKEN \
    --output report.json --html-output report.html \
    --compare-previous report_prev.json \
    --webhook $SLACK_WEBHOOK_URL
```

Only genuinely new findings trigger the webhook alert.
