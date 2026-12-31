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
├── .github/workflows/    # CI, dependency audit and release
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

API credentials are read from environment variables and are never accepted as CLI
arguments:

| Provider | Environment variable |
| --- | --- |
| Have I Been Pwned | `BLUEOSINT_HIBP_API_KEY` |
| Shodan | `BLUEOSINT_SHODAN_API_KEY` |
| GitHub | `BLUEOSINT_GITHUB_TOKEN` |
| AbuseIPDB | `BLUEOSINT_ABUSEIPDB_API_KEY` |
| VirusTotal | `BLUEOSINT_VIRUSTOTAL_API_KEY` |
| Webhook | `BLUEOSINT_WEBHOOK_URL` |

The shared HTTP client uses finite timeouts, retries safe requests for transient
failures and rate limits, and honors provider `Retry-After` headers. Tune it
with `BLUEOSINT_HTTP_TIMEOUT`, `BLUEOSINT_HTTP_RETRIES`, and
`BLUEOSINT_HTTP_BACKOFF`. POST webhooks are not automatically retried to avoid
duplicate alerts. Webhook destinations must use HTTPS and must not include
embedded URL credentials.

Install for development with `python -m pip install -e '.[dev]'`. Run tests
with `python -m unittest discover -s tests -v`. Dependency vulnerability
auditing runs in GitHub Actions; Dependabot checks Python and Actions updates
weekly.

The dashboard supports section filtering and JSON export. Its 0–100 risk score
is a transparent heuristic based on available findings, not a formal security
rating or substitute for analyst review.


## Risk scoring, SARIF, and scan history

The report includes a documented weighted heuristic in `risk_assessment`.
Weights and severity thresholds live in `blueosint/risk.py`; the score is
for analyst triage only and must not be interpreted as a compliance grade.
The dashboard uses the same score when a report contains this assessment.

Use `--sarif-output report.sarif` to export findings in SARIF 2.1.0 format
for GitHub code scanning or other compatible tools. Use `--history
scan-history.jsonl` to append one compact JSON record per scan for trend
analysis. Keep history files access-controlled because they may reveal asset
names and exposure metadata.

AbuseIPDB IP lookups support `--workers 1-8`. The default is sequential
(`1`) to avoid unexpectedly exceeding provider rate limits; increase it only
when your subscription and API limits allow concurrent requests.



## CI, coverage, and release integrity

Pull requests run the test suite across Python 3.11–3.13, build source and wheel distributions, validate package metadata with `twine check`, and publish a branch coverage XML artifact for each interpreter. Coverage is currently informational; establish a minimum after observing a stable baseline rather than introducing a brittle threshold.

Tagged releases receive a GitHub artifact build-provenance attestation for the wheel and source archive. Consumers can verify release provenance using GitHub's artifact attestation tooling.

CodeQL scanning is managed by GitHub's repository-level default setup. This repository intentionally does not include a competing advanced-setup CodeQL workflow: GitHub rejects advanced SARIF uploads while default setup is enabled. Keep default setup enabled under **Settings → Code security → Code scanning** to retain automatic security analysis.

## PyPI Trusted Publishing (optional)

Version tags (for example, `v0.3.0`) build source and wheel distributions, attest their build provenance, and attach them to a GitHub Release. Publishing to PyPI is a separate, manual opt-in so a normal tag push cannot accidentally publish a package publicly.

Before enabling PyPI publishing, configure a trusted publisher on PyPI for the `blueosint` project (or create a pending publisher if the project does not exist yet):

- Owner: `ShashankD210`
- Repository: `BlueOSINT`
- Workflow filename: `.github/workflows/release.yml`
- GitHub Actions environment: `pypi`

Then, in GitHub **Settings → Environments**, create or review the `pypi` environment and add required reviewers (ideally a maintainer who is not the workflow initiator) and deployment branch/tag restrictions appropriate to your release policy. This provides a human approval gate before publishing. Open **Actions → Build and publish GitHub release → Run workflow**, select the `main` branch, enter an existing semantic-version tag such as `v0.3.0`, and set **Publish to PyPI** to true. Manual release dispatches from branches other than `main` are rejected by the release job; the PyPI publishing job also requires a manual dispatch from `main`. The workflow validates that the selected ref is a version tag and uses GitHub OIDC; only the publishing job receives `id-token: write`. The build job receives the separate permissions needed to create the GitHub Release and provenance attestation. Checkout does not persist its write-capable Git credential; the explicit `GH_TOKEN` is scoped to the GitHub Release step. No long-lived PyPI API token or GitHub secret is required. Normal tag pushes continue to publish only GitHub Releases. The GitHub Release asset upload is safe to repeat on manual reruns.


## Reliability, logging, and continuous monitoring

DNS results now include a `record_status` map (`ok`, `no_record`, `nxdomain`,
`timeout`, `resolver_error`, or `error`). SPF/DMARC are reported as
`null` when DNS could not be evaluated, preventing resolver outages from
being treated as missing controls. TLS results include a `status` and
diagnostic for certificate validation, DNS, timeout, connection, and handshake
failures. A provider lookup that is rate-limited or incomplete is represented
as unavailable (`null`), not as an empty result.

Use `--log-format json` for one-JSON-object-per-line logs. Provider HTTP GETs
use bounded retries for transient failures and HTTP 429 responses, honor
`Retry-After`, and avoid logging URL query parameters that may contain API
keys. POST webhooks remain non-retried to prevent duplicate notifications.

The dashboard search now filters matching table rows as well as whole sections.
Typosquat candidates are checked against A, AAAA, MX, and NS records. Reports
preserve registered, NXDOMAIN, unknown (resolver-failed), and no-record
candidate buckets so an incomplete DNS check is not presented as a clean
result. TLS wildcard matching rejects common public suffixes such as `*.com`
and `*.co.uk`; this conservative guard is a curated subset, not a complete
Public Suffix List.

### GitHub Actions scheduled scans

The repository workflow `.github/workflows/scheduled-scan.yml` supports a
daily scheduled scan and manual dispatch. Configure the repository variable
`BLUEOSINT_TARGET` with an authorized domain or IP. Optional provider
credentials can be supplied as repository Actions secrets using the same
`BLUEOSINT_*` names documented above. To receive change alerts, configure
the optional `BLUEOSINT_WEBHOOK_URL` secret with an HTTPS incoming-webhook
URL. Each run downloads the previous successful run's artifact when available,
compares the new JSON report with that baseline, appends to the prior JSONL
history, and sends a webhook only when new findings are detected. The first
successful run establishes the baseline. Reports are uploaded as workflow
artifacts and retained for 14 days; no scan output is committed to the source
branch. If the previous artifact has expired or is unavailable, that run
establishes a fresh baseline without comparison.
