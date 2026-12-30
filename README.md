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
│   ├── cli.py            # CLI, scan orchestration and outputs
│   ├── scanner.py        # passive provider integrations
│   ├── http_client.py    # pooled HTTP, timeouts and retries
│   ├── risk.py           # weighted risk model
│   ├── sarif.py          # SARIF 2.1.0 export
│   ├── report.py         # HTML generation, diff and webhook
│   └── templates/
│       └── dashboard.html
├── tests/                # unit and mocked provider integration tests
├── .github/workflows/    # CI, dependency audit, CodeQL and release
├── blueteam_osint.py     # compatibility CLI wrapper
├── pyproject.toml        # package metadata and dependencies
└── README.md
```

## Requirements

- Python 3.11+
- `requests`
- `dnspython`
- `python-whois`

Install dependencies:

```bash
python -m pip install .
```

## Usage

```bash
# Domain scan
blueosint --domain example.com

# URL scan
blueosint --domain https://example.com

# IP address scan
blueosint --domain 93.184.216.34

# With API keys
BLUEOSINT_HIBP_API_KEY=YOUR_KEY blueosint --domain example.com --email user@example.com
BLUEOSINT_SHODAN_API_KEY=YOUR_KEY blueosint --domain example.com
BLUEOSINT_GITHUB_TOKEN=YOUR_TOKEN blueosint --domain example.com
BLUEOSINT_ABUSEIPDB_API_KEY=YOUR_KEY blueosint --domain example.com
BLUEOSINT_VIRUSTOTAL_API_KEY=YOUR_KEY blueosint --domain example.com

# Extra modules
blueosint --domain example.com --typosquat --wayback --tls-check
python3 blueteam_osint.py --domain example.com --company-name "Example Corp" --employee-recon

# Generate both JSON and HTML reports
python3 blueteam_osint.py --domain example.com --output report.json --html-output report.html

# Scheduled scan with change detection and webhook alerting
python3 blueteam_osint.py --domain example.com --typosquat --tls-check \
  --wayback \
  --output report.json --html-output report.html \
  --compare-previous report_prev.json \
  --webhook $BLUEOSINT_WEBHOOK_URL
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
    --wayback \
    --output report.json --html-output report.html \
    --compare-previous report_prev.json \
    --webhook $SLACK_WEBHOOK_URL
```

Only genuinely new findings trigger the webhook alert.

## API credentials and HTTP policy

API credentials are read from environment variables and are never accepted as CLI arguments:

| Provider | Environment variable |
| --- | --- |
| Have I Been Pwned | `BLUEOSINT_HIBP_API_KEY` |
| Shodan | `BLUEOSINT_SHODAN_API_KEY` |
| GitHub | `BLUEOSINT_GITHUB_TOKEN` |
| AbuseIPDB | `BLUEOSINT_ABUSEIPDB_API_KEY` |
| VirusTotal | `BLUEOSINT_VIRUSTOTAL_API_KEY` |
| Webhook | `BLUEOSINT_WEBHOOK_URL` |

The shared HTTP client uses finite timeouts, retries safe requests for transient failures and rate limits, and honors provider `Retry-After` headers. Tune it with `BLUEOSINT_HTTP_TIMEOUT`, `BLUEOSINT_HTTP_RETRIES`, and `BLUEOSINT_HTTP_BACKOFF`. POST webhooks are not automatically retried to avoid duplicate alerts. Webhook destinations must use HTTPS and must not include embedded URL credentials.

Install for development with `python -m pip install -e '.[dev]'`. Run tests with `python -m unittest discover -s tests -v`. Dependency vulnerability auditing runs in GitHub Actions; Dependabot checks Python and Actions updates weekly.

The dashboard supports section filtering and JSON export. Its 0–100 risk score is a transparent heuristic based on available findings, not a formal security rating or substitute for analyst review.

## Risk scoring, SARIF, and scan history

The report includes a documented weighted heuristic in `risk_assessment`. Weights and severity thresholds live in `blueosint/risk.py`; the score is for analyst triage only and must not be interpreted as a compliance grade. The dashboard uses the same score when a report contains this assessment.

Use `--sarif-output report.sarif` to export findings in SARIF 2.1.0 format for GitHub code scanning or other compatible tools. Use `--history scan-history.jsonl` to append one compact scan record per scan for trend analysis. Keep history files access-controlled because they may reveal asset names and exposure metadata.

AbuseIPDB IP lookups support `--workers 1-8`. The default is sequential (`1`) to avoid unexpectedly exceeding provider rate limits; increase it only when your subscription and API limits allow concurrent requests.

## GitHub releases and PyPI publishing

Push a version tag (for example, `git tag v0.3.0 && git push origin v0.3.0`) to build source and wheel distributions, attest their build provenance, and attach them to a GitHub Release.

PyPI publishing is available as an explicit, manual opt-in after configuring Trusted Publishing on PyPI. To configure the publisher:

1. On PyPI, open the `blueosint` project (or add a pending publisher if the project has not been created) and go to **Publishing**.
2. Add a **GitHub** trusted publisher with owner `ShashankD210`, repository `BlueOSINT`, workflow filename `.github/workflows/release.yml`, and environment name `pypi`.
3. In GitHub, ensure the repository allows GitHub Actions to use the `pypi` deployment environment. The workflow declares this environment and requests only the OIDC `id-token: write` permission in its PyPI publishing job.
4. After the PyPI publisher is configured and the package metadata/version are ready, open **Actions → Build and publish GitHub release → Run workflow**, enter an existing release tag, and set **Publish to PyPI** to true.

Normal tag pushes only publish GitHub Releases; they do not publish to PyPI. This prevents accidental public package releases before the owner explicitly opts in. No long-lived PyPI API token or GitHub secret is required. The workflow's GitHub Release upload is idempotent for manual reruns and replaces existing assets for the selected tag.

## CI, coverage, and release integrity

Pull requests run the test suite across Python 3.11–3.13 and publish a branch coverage XML artifact for each interpreter. Coverage is currently informational; establish a minimum after observing a stable baseline rather than introducing a brittle threshold.

Tagged releases receive a GitHub artifact build-provenance attestation for the wheel and source archive. Consumers can verify release provenance using GitHub's artifact attestation tooling.
