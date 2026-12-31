import json
import os
import sys
import time
import logging
from concurrent.futures import ThreadPoolExecutor
from .http_client import request_get
from datetime import datetime, timezone
from ipaddress import ip_address
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    print("Missing dependency: pip install requests --break-system-packages")
    sys.exit(1)


def parse_target(target):
    """
    Normalize and validate a domain, HTTP(S) URL, or IP address.
    Returns (kind, value), where kind is 'domain' or 'ip'.
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError("target must be a non-empty domain, HTTP(S) URL, or IP address")
    target = target.strip()
    if any(ch.isspace() for ch in target):
        raise ValueError("target must not contain whitespace")

    if "://" in target:
        parsed = urlparse(target)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ValueError("only absolute HTTP(S) URLs are supported")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URLs containing credentials are not supported")
        try:
            parsed.port
        except ValueError as exc:
            raise ValueError("URL contains an invalid port") from exc
        hostname = parsed.hostname or ""
    else:
        hostname = target

    hostname = hostname.rstrip(".").lower()
    try:
        address = ip_address(hostname)
        return "ip", str(address)
    except ValueError:
        pass
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("target contains an invalid internationalized domain") from exc
    if len(hostname) > 253 or not hostname:
        raise ValueError("domain name length is invalid")
    labels = hostname.split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63
        or not (label[0].isalnum() and label[-1].isalnum())
        or any(not (ch.isalnum() or ch == "-") for ch in label)
        for label in labels
    ):
        raise ValueError("target is not a valid fully-qualified domain name or IP address")
    return "domain", hostname


# ---------------------------------------------------------------------------
# Module 1: Subdomain enumeration via Certificate Transparency (crt.sh)
# ---------------------------------------------------------------------------
def enumerate_subdomains(domain, timeout=15):
    """
    Query crt.sh (public Certificate Transparency log aggregator) for
    certificates issued to the domain, revealing subdomains that have
    had TLS certs issued for them. Fully passive, no contact with target.
    """
    print(f"[*] Enumerating subdomains for {domain} via crt.sh ...")
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains = set()
    try:
        resp = request_get(url, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        for entry in data:
            name_value = entry.get("name_value", "")
            for name in name_value.split("\n"):
                name = name.strip().lower()
                if (name == domain or name.endswith("." + domain)) and "*" not in name:
                    subdomains.add(name)
    except requests.exceptions.RequestException as e:
        logging.exception("Certificate Transparency lookup failed for %s", domain)
    except json.JSONDecodeError:
        logging.warning("Certificate Transparency provider returned invalid JSON")

    return sorted(subdomains)


# ---------------------------------------------------------------------------
# Module 2: DNS exposure check
# ---------------------------------------------------------------------------
def check_dns_exposure(domain):
    """
    Check DNS records relevant to security posture:
    - A/AAAA: exposed hosts
    - MX: mail infrastructure
    - TXT: SPF record presence (anti-spoofing)
    - NS: nameservers
    - DMARC record presence (via _dmarc subdomain TXT)
    """
    print(f"[*] Checking DNS exposure for {domain} ...")
    try:
        import dns.resolver
    except ImportError:
        logging.error("dnspython is not installed; DNS checks are unavailable")
        return {}

    results = {}
    record_status = {}
    record_types = ["A", "AAAA", "MX", "NS", "TXT"]
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    def resolve_record(name, rtype):
        try:
            answers = resolver.resolve(name, rtype)
            return [str(answer) for answer in answers], "ok"
        except dns.resolver.NXDOMAIN:
            return [], "nxdomain"
        except dns.resolver.NoAnswer:
            return [], "no_record"
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
            return [], "timeout"
        except dns.resolver.NoNameservers as exc:
            logging.warning("DNS resolver unavailable for %s %s: %s", name, rtype, exc)
            return [], "resolver_error"
        except Exception:
            logging.exception("Unexpected DNS %s lookup failure for %s", rtype, name)
            return [], "error"

    for rtype in record_types:
        records, status = resolve_record(domain, rtype)
        results[rtype] = records
        record_status[rtype] = status

    # Unknown DNS states must not be reported as missing security controls.
    txt_status = record_status["TXT"]
    results["SPF_present"] = (
        any("v=spf1" in txt.lower() for txt in results["TXT"])
        if txt_status == "ok" else
        False if txt_status in ("no_record", "nxdomain") else None
    )

    dmarc_records, dmarc_status = resolve_record(f"_dmarc.{domain}", "TXT")
    results["DMARC"] = dmarc_records
    results["DMARC_present"] = (
        bool(dmarc_records) if dmarc_status == "ok" else
        False if dmarc_status in ("nxdomain", "no_record") else None
    )
    record_status["DMARC"] = dmarc_status
    results["record_status"] = record_status
    return results


# ---------------------------------------------------------------------------
# Module 3: Breach exposure check (Have I Been Pwned)
# ---------------------------------------------------------------------------
def check_breach_exposure(email, hibp_api_key, timeout=15):
    """
    Query the Have I Been Pwned API for known breaches involving an email
    address. Requires the user's own HIBP API key (paid, self-service at
    haveibeenpwned.com/API/Key). This checks exposure, it does not access
    or dump any credential data.
    """
    print(f"[*] Checking breach exposure for {email} ...")
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
    headers = {
        "hibp-api-key": hibp_api_key,
        "user-agent": "BlueTeam-OSINT-Tool"
    }
    try:
        resp = request_get(url, headers=headers, timeout=timeout)
        if resp.status_code == 200:
            return resp.json()
        elif resp.status_code == 404:
            return []  # no breaches found
        elif resp.status_code == 401:
            logging.error("Have I Been Pwned rejected the configured API key")
            return None
        elif resp.status_code == 429:
            logging.warning("Have I Been Pwned rate limit reached (Retry-After=%s)",
                            resp.headers.get("Retry-After"))
            return None
        else:
            logging.error("Have I Been Pwned returned HTTP %s", resp.status_code)
            return None
    except requests.exceptions.RequestException as e:
        logging.exception("Have I Been Pwned request failed")
        return None


# ---------------------------------------------------------------------------
# Module 4: WHOIS summary
# ---------------------------------------------------------------------------
def check_whois(domain):
    print(f"[*] Fetching WHOIS summary for {domain} ...")
    try:
        import whois
    except ImportError:
        logging.error("python-whois is not installed; WHOIS checks are unavailable")
        return {}

    try:
        w = whois.whois(domain)
        return {
            "registrar": str(w.get("registrar")),
            "creation_date": str(w.get("creation_date")),
            "expiration_date": str(w.get("expiration_date")),
            "name_servers": [str(ns) for ns in (w.get("name_servers") or [])],
        }
    except Exception:
        logging.exception("WHOIS lookup failed for %s", domain)
        return {}


# ---------------------------------------------------------------------------
# Module 5: Exposed hosts/services via Shodan
# ---------------------------------------------------------------------------
def check_shodan_exposure(target, shodan_api_key, timeout=15, is_ip=False):
    """
    Query Shodan for internet-facing hosts/services associated with the
    domain or IP. Shodan indexes what's already publicly scannable - this reads
    that index, it does not scan anything itself. Requires your own
    Shodan API key.
    """
    print(f"[*] Checking Shodan for exposed services on {target} ...")
    headers = {"Accept": "application/json"}
    hosts = []
    try:
        if is_ip:
            url = f"https://api.shodan.io/shodan/host/{target}"
            params = {"key": shodan_api_key}
            resp = request_get(url, params=params, headers=headers, timeout=timeout)
            if resp.status_code == 401:
                logging.error("Shodan rejected the configured API key")
                return None
            if resp.status_code == 429:
                logging.warning("Shodan rate limit reached")
                return None
            resp.raise_for_status()
            data = resp.json()
            for port_info in data.get("data", []):
                hosts.append({
                    "ip": data.get("ip_str") or target,
                    "port": port_info.get("port"),
                    "org": data.get("org"),
                    "product": port_info.get("product"),
                    "hostnames": data.get("hostnames", []),
                })
        else:
            url = "https://api.shodan.io/shodan/host/search"
            params = {"key": shodan_api_key, "query": f"hostname:{target}"}
            resp = request_get(url, params=params, headers=headers, timeout=timeout)
            if resp.status_code == 401:
                logging.error("Shodan rejected the configured API key")
                return None
            if resp.status_code == 429:
                logging.warning("Shodan rate limit reached")
                return None
            resp.raise_for_status()
            data = resp.json()
            for match in data.get("matches", []):
                hosts.append({
                    "ip": match.get("ip_str"),
                    "port": match.get("port"),
                    "org": match.get("org"),
                    "product": match.get("product"),
                    "hostnames": match.get("hostnames", []),
                })
        return hosts
    except requests.exceptions.RequestException as e:
        logging.exception("Shodan request failed for %s", target)
        return None


# ---------------------------------------------------------------------------
# Module 6: Leaked secrets on GitHub
# ---------------------------------------------------------------------------
def check_github_leaks(domain, github_token, timeout=15):
    """
    Search public GitHub code for the domain alongside common secret
    keywords (password, api_key, secret, token) to spot accidentally
    committed credentials referencing your org. Requires a GitHub
    personal access token (no special scopes needed for public search).
    """
    print(f"[*] Searching GitHub for potential leaked secrets referencing {domain} ...")
    url = "https://api.github.com/search/code"
    headers = {
        "Authorization": f"token {github_token}",
        "Accept": "application/vnd.github+json",
    }
    keywords = ["password", "api_key", "secret", "token"]
    findings = []
    for kw in keywords:
        query = f'"{domain}" {kw}'
        try:
            resp = request_get(url, headers=headers, params={"q": query, "per_page": 5}, timeout=timeout)
            if resp.status_code == 401:
                logging.error("GitHub rejected the configured token")
                return None
            if resp.status_code == 403 or resp.status_code == 429:
                remaining = resp.headers.get("X-RateLimit-Remaining")
                reset = resp.headers.get("X-RateLimit-Reset")
                logging.warning("GitHub code-search rate limit/permission response "
                                "(remaining=%s reset=%s); returning incomplete status",
                                remaining, reset)
                return None
            resp.raise_for_status()
            data = resp.json()
            for item in data.get("items", []):
                findings.append({
                    "keyword": kw,
                    "repo": item.get("repository", {}).get("full_name"),
                    "path": item.get("path"),
                    "url": item.get("html_url"),
                })
            time.sleep(2)  # be polite to the search API's tight rate limit
        except (requests.exceptions.RequestException, ValueError, TypeError) as exc:
            # A partial list can look like a complete clean result. Preserve
            # the distinction by marking the whole provider check unavailable.
            logging.exception("GitHub code search incomplete for keyword %s", kw)
            return None
    return findings


# ---------------------------------------------------------------------------
# Module 7: Typosquat detection
# ---------------------------------------------------------------------------
def generate_typosquats(domain):
    """
    Generate common permutations of the registrable label, not a leading
    subdomain. A small multi-label public-suffix list handles common ccTLDs;
    unknown suffixes use the final label as the suffix.
    """
    labels = domain.rstrip(".").lower().split(".")
    if len(labels) < 2:
        return []
    last_two = ".".join(labels[-2:])
    suffix_label_count = 2 if last_two in _COMMON_MULTI_LABEL_PUBLIC_SUFFIXES else 1
    registrable_index = len(labels) - suffix_label_count - 1
    if registrable_index < 0:
        return []
    name = labels[registrable_index]
    suffix = ".".join(labels[registrable_index + 1:])
    candidates = set()

    adjacent = {
        'a': 'qs', 'b': 'vn', 'c': 'xv', 'd': 'sf', 'e': 'wr', 'f': 'dg',
        'g': 'fh', 'h': 'gj', 'i': 'uo', 'j': 'hk', 'k': 'jl', 'l': 'k',
        'm': 'n', 'n': 'bm', 'o': 'ip', 'p': 'o', 'q': 'wa', 'r': 'et',
        's': 'ad', 't': 'ry', 'u': 'yi', 'v': 'cb', 'w': 'qe', 'x': 'zc',
        'y': 'tu', 'z': 'x'
    }

    # omission and separator insertion
    for i in range(len(name)):
        candidates.add(name[:i] + name[i+1:])
    for i in range(1, len(name)):
        candidates.add(name[:i] + "-" + name[i:])
    # duplication
    for i in range(len(name)):
        candidates.add(name[:i] + name[i] + name[i:])
    # transposition
    for i in range(len(name) - 1):
        candidates.add(name[:i] + name[i+1] + name[i] + name[i+2:])
    # adjacent-key substitution
    for i, ch in enumerate(name):
        for sub in adjacent.get(ch, ""):
            candidates.add(name[:i] + sub + name[i+1:])
    candidates.discard(name)
    candidates.discard("")
    full = {f"{candidate}.{suffix}" for candidate in candidates}
    # Common TLD swaps are meaningful only for a single-label suffix.
    if suffix.count(".") == 0:
        for alt_tld in ("net", "org", "co", "io", "info", "cc"):
            if alt_tld != suffix:
                full.add(f"{name}.{alt_tld}")
    return sorted(full)


_COMMON_MULTI_LABEL_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.nz", "org.nz", "com.br", "com.cn", "com.sg", "com.in", "co.in",
    "firm.in", "net.in", "org.in", "co.jp", "ne.jp", "or.jp", "com.mx",
    "com.tr", "com.tw", "com.hk", "com.ar", "co.za", "com.pl", "com.ua",
})


def check_typosquats_detailed(domain, limit=80):
    """Return registered, unregistered, unresolved, and empty-record candidates.

    A candidate is registered when A/AAAA/MX/NS records are found. NXDOMAIN
    indicates a nonexistent DNS name. Timeouts and resolver errors are kept in
    an explicit unknown bucket, while NoAnswer across all queried types is
    reported separately because it does not prove registration status.
    """
    print(f"[*] Checking typosquat candidates for {domain} ...")
    try:
        import dns.resolver
    except ImportError:
        logging.error("dnspython is not installed; typosquat checks are unavailable")
        return {"status": "unavailable", "checked": 0, "registered": [],
                "unregistered": [], "unknown": [], "no_records": []}

    candidates = generate_typosquats(domain)[:max(0, limit)]
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 3
    result = {"status": "ok", "checked": len(candidates), "registered": [],
              "unregistered": [], "unknown": [], "no_records": []}
    for candidate in candidates:
        saw_unknown = False
        saw_no_answer = False
        resolved = False
        for record_type in ("A", "AAAA", "MX", "NS"):
            try:
                resolver.resolve(candidate, record_type)
                result["registered"].append(candidate)
                resolved = True
                break
            except dns.resolver.NXDOMAIN:
                result["unregistered"].append(candidate)
                resolved = True
                break
            except dns.resolver.NoAnswer:
                saw_no_answer = True
            except (dns.resolver.LifetimeTimeout, dns.exception.Timeout,
                    dns.resolver.NoNameservers) as exc:
                saw_unknown = True
                logging.debug("Typosquat DNS state unknown for %s (%s): %s",
                              candidate, record_type, exc)
            except Exception:
                saw_unknown = True
                logging.exception("Typosquat lookup failed for %s (%s)",
                                  candidate, record_type)
        if not resolved:
            result["unknown" if saw_unknown else "no_records"].append(candidate)
    return result


def check_typosquats(domain, limit=80):
    """Backward-compatible list-only wrapper for registered look-alike domains."""
    return check_typosquats_detailed(domain, limit=limit)["registered"]


def _hostname_matches_san(hostname, san_names):
    """Match a hostname against DNS SAN entries using conservative wildcards.

    Wildcards must cover exactly one left-most label and may not be issued
    directly over a public suffix (for example, *.com or *.co.uk). The
    multi-label suffix guard is intentionally conservative and covers common
    public suffixes without claiming to embed the full Public Suffix List.
    """
    hostname = hostname.rstrip(".").lower()
    hostname_labels = hostname.split(".")
    for san_name in san_names:
        pattern = san_name.rstrip(".").lower()
        if pattern == hostname:
            return True
        if pattern.startswith("*."):
            suffix = pattern[2:]
            suffix_labels = suffix.split(".")
            if (len(suffix_labels) < 2
                    or suffix in _COMMON_MULTI_LABEL_PUBLIC_SUFFIXES
                    or any(not label or label == "*" for label in suffix_labels)):
                continue
            if (len(hostname_labels) == len(suffix_labels) + 1
                    and hostname.endswith("." + suffix)):
                return True
    return False


# ---------------------------------------------------------------------------
# Module 8: TLS certificate check
# ---------------------------------------------------------------------------
def check_tls_certificate(domain, port=443, timeout=10):
    """
    Connect to the domain's own TLS endpoint and inspect the certificate
    it presents: issuer, expiry, and whether the domain matches what the
    cert was issued for. Passive from the target's point of view - this
    is the same handshake any browser performs.
    """
    print(f"[*] Checking TLS certificate for {domain}:{port} ...")
    import ssl
    import socket
    from datetime import datetime as dt

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        not_after = dt.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (not_after - dt.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", []))
        san = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        return {
            "status": "ok",
            "issuer": issuer.get("organizationName") or issuer.get("commonName"),
            "expires": cert["notAfter"],
            "days_until_expiry": days_left,
            "san_hostnames": san,
            "hostname_covered": _hostname_matches_san(domain, san),
        }
    except ssl.SSLCertVerificationError as exc:
        verify_message = getattr(exc, "verify_message", str(exc))
        hostname_mismatch = (
            "hostname mismatch" in verify_message.lower()
            or "ip address mismatch" in verify_message.lower()
        )
        logging.warning("TLS certificate verification failed for %s:%s: %s",
                        domain, port, verify_message)
        return {
            "status": "hostname_mismatch" if hostname_mismatch else "certificate_invalid",
            "diagnostic": verify_message,
            "verification_code": getattr(exc, "verify_code", None),
            "hostname_covered": False if hostname_mismatch else None,
        }
    except socket.gaierror as exc:
        logging.warning("TLS DNS resolution failed for %s:%s: %s", domain, port, exc)
        return {"status": "dns_failure", "diagnostic": str(exc),
                "hostname_covered": None}
    except (socket.timeout, TimeoutError) as exc:
        logging.warning("TLS connection timed out for %s:%s", domain, port)
        return {"status": "connection_timeout", "diagnostic": str(exc),
                "hostname_covered": None}
    except ssl.SSLError as exc:
        logging.warning("TLS protocol/handshake failure for %s:%s: %s",
                        domain, port, exc)
        return {"status": "tls_handshake_failed", "diagnostic": str(exc),
                "hostname_covered": None}
    except (ConnectionError, OSError) as exc:
        logging.warning("TLS connection failed for %s:%s: %s", domain, port, exc)
        return {"status": "connection_failed", "diagnostic": str(exc),
                "hostname_covered": None}
    except (KeyError, ValueError) as exc:
        logging.exception("TLS certificate data could not be parsed for %s:%s",
                          domain, port)
        return {"status": "certificate_parse_error", "diagnostic": str(exc),
                "hostname_covered": None}
    except Exception as exc:
        logging.exception("Unexpected TLS check failure for %s:%s", domain, port)
        return {"status": "error", "diagnostic": str(exc),
                "hostname_covered": None}


# ---------------------------------------------------------------------------
# Module 9: Wayback Machine history
# ---------------------------------------------------------------------------
def check_wayback_history(domain, timeout=15):
    """
    Query the Internet Archive's Wayback Machine CDX API for how many
    snapshots exist of the domain and its earliest/latest capture. Useful
    for spotting old pages (staging sites, forgotten admin panels) that
    may still be indexed even if no longer intentionally exposed.
    """
    print(f"[*] Checking Wayback Machine history for {domain} ...")
    url = "https://web.archive.org/cdx/search/cdx"
    params = {
        "url": f"{domain}/*",
        "output": "json",
        "collapse": "urlkey",
        "limit": 20,
        "fl": "timestamp,original,statuscode",
    }
    try:
        resp = request_get(url, params=params, timeout=timeout)
        resp.raise_for_status()
        rows = resp.json()
        if not rows or len(rows) < 2:
            return {"snapshot_count": 0, "sample_urls": []}
        header, data = rows[0], rows[1:]
        return {
            "snapshot_count": len(data),
            "earliest": data[-1][0] if data else None,
            "latest": data[0][0] if data else None,
            "sample_urls": [row[1] for row in data[:10]],
        }
    except requests.exceptions.RequestException as e:
        logging.exception("Wayback Machine request failed for %s", domain)
        return None
    except (json.JSONDecodeError, IndexError):
        return {"snapshot_count": 0, "sample_urls": []}


# ---------------------------------------------------------------------------
# Module 10: IP reputation via AbuseIPDB
# ---------------------------------------------------------------------------
def check_ip_reputation(ips, abuseipdb_key, timeout=15, max_workers=1):
    """Check IP reputation with bounded, configurable concurrency.

    The conservative default is sequential to respect provider rate limits.
    Set max_workers explicitly only when your AbuseIPDB plan permits it.
    """
    if not 1 <= max_workers <= 8:
        raise ValueError("max_workers must be between 1 and 8")
    print(f"[*] Checking IP reputation for {len(ips)} address(es) via AbuseIPDB "
          f"(workers={max_workers}) ...")
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": abuseipdb_key, "Accept": "application/json"}

    def lookup(ip):
        try:
            resp = request_get(url, headers=headers,
                               params={"ipAddress": ip, "maxAgeInDays": 90},
                               timeout=timeout)
            if resp.status_code == 401:
                logging.error("AbuseIPDB rejected the configured API key")
                return {"ip": ip, "status": "auth_error"}
            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                logging.warning("AbuseIPDB rate limit reached for %s (Retry-After=%s)",
                                ip, retry_after)
                return {"ip": ip, "status": "rate_limited",
                        "retry_after": retry_after}
            resp.raise_for_status()
            data = resp.json().get("data", {})
            time.sleep(1)  # preserve per-worker pacing for provider rate limits
            return {
                "ip": ip,
                "status": "ok",
                "abuse_score": data.get("abuseConfidenceScore"),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
                "total_reports": data.get("totalReports"),
            }
        except requests.exceptions.RequestException as exc:
            logging.exception("AbuseIPDB request failed for %s", ip)
            return {"ip": ip, "status": "request_error", "error": str(exc)}
        except (ValueError, TypeError, AttributeError) as exc:
            logging.exception("AbuseIPDB returned an invalid response for %s", ip)
            return {"ip": ip, "status": "invalid_response", "error": str(exc)}

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = list(executor.map(lookup, ips))
    if any(result.get("status") != "ok" for result in results):
        logging.warning("One or more AbuseIPDB lookups were incomplete")
    return results


# Module 11: VirusTotal intel
# ---------------------------------------------------------------------------
def check_virustotal(target, vt_api_key, timeout=15, is_ip=False):
    """
    Query VirusTotal's domain or IP report: vendor reputation score, category
    tags, and count of detected malicious URLs/files historically
    associated with the target. Useful both for checking your own
    domain/IP reputation and for triaging a suspicious one. Requires your
    own VirusTotal API key (free tier available, rate-limited).
    """
    if is_ip:
        print(f"[*] Checking VirusTotal IP report for {target} ...")
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{target}"
    else:
        print(f"[*] Checking VirusTotal domain report for {target} ...")
        url = f"https://www.virustotal.com/api/v3/domains/{target}"
    headers = {"x-apikey": vt_api_key}
    try:
        resp = request_get(url, headers=headers, timeout=timeout)
        if resp.status_code == 401:
            logging.error("VirusTotal rejected the configured API key")
            return None
        if resp.status_code == 429:
            logging.warning("VirusTotal rate limit reached (Retry-After=%s)",
                            resp.headers.get("Retry-After"))
            return None
        if resp.status_code == 404:
            return {"found": False}
        resp.raise_for_status()
        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        result = {
            "found": True,
            "reputation": attrs.get("reputation"),
            "malicious_votes": stats.get("malicious", 0),
            "suspicious_votes": stats.get("suspicious", 0),
            "harmless_votes": stats.get("harmless", 0),
            "total_votes_reporting": sum(stats.values()) if stats else 0,
        }
        if not is_ip:
            result["categories"] = attrs.get("categories", {})
        return result
    except requests.exceptions.RequestException as e:
        logging.exception("VirusTotal request failed for %s", target)
        return None


# ---------------------------------------------------------------------------
# Module 12: Employee/phishing-surface footprint (search dorks, no scraping)
# ---------------------------------------------------------------------------
def generate_employee_recon_dorks(domain, company_name=None):
    """
    Build a set of search-engine dork queries a blue team analyst can run
    manually (or via a licensed search API) to assess employee/phishing
    exposure: exposed email address patterns, leaked documents, and
    social-engineering-relevant public postings. This function does NOT
    scrape LinkedIn or any platform directly - most platforms' ToS
    prohibit automated scraping, and doing so isn't something this tool
    performs. It only builds the query strings for a human to run.
    """
    print(f"[*] Building employee/phishing-surface recon queries for {domain} ...")
    name = company_name or domain.split(".")[0]
    dorks = [
        f'site:{domain} filetype:pdf',
        f'site:{domain} filetype:xlsx OR filetype:docx OR filetype:pptx',
        f'"@{domain}" -site:{domain}',
        f'site:pastebin.com "{domain}"',
        f'site:linkedin.com/in "{name}"',
        f'site:github.com "{domain}" password OR secret OR key',
        f'intitle:"index of" "{domain}"',
        f'"{name}" employee directory OR staff list',
    ]
    return {
        "note": "Run these manually in a search engine, or via a licensed search API. "
                "This tool does not automate scraping of search results or social platforms.",
        "queries": dorks,
    }
