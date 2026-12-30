"""Transparent heuristic risk scoring for BlueOSINT reports.

Weights are additive and capped at 100. They are triage aids, not a formal
security rating; missing provider data is not treated as a clean result.
"""

WEIGHTS = {
    "missing_spf": 8,
    "missing_dmarc": 12,
    "breach_per_record": 8,
    "breach_cap": 24,
    "github_leak_per_hit": 5,
    "github_leak_cap": 20,
    "typosquat_per_domain": 3,
    "typosquat_cap": 12,
    "tls_expiring_30_days": 10,
    "tls_hostname_mismatch": 15,
    "abuseipdb_over_25": 8,
    "virustotal_malicious_votes": 12,
}


def assess_risk(report):
    """Return a score, severity, and auditable list of weighted signals."""
    dns = report.get("dns") or {}
    tls = report.get("tls") or {}
    vt = report.get("virustotal") or {}
    breaches = (report.get("breach_check") or {}).get("breaches") or []
    leaks = report.get("github_leaks") or []
    typos = report.get("typosquats") or []
    signals = []

    def add(key, count=1, detail=None):
        weight = WEIGHTS[key]
        points = weight * count
        signals.append({"signal": key, "count": count, "points": points,
                        "detail": detail or key.replace("_", " ")})

    if dns.get("SPF_present") is False:
        add("missing_spf", detail="SPF record not found")
    if dns.get("DMARC_present") is False:
        add("missing_dmarc", detail="DMARC record not found")
    if breaches:
        add("breach_per_record", min(len(breaches), WEIGHTS["breach_cap"] // WEIGHTS["breach_per_record"]),
            f"{len(breaches)} breach record(s)")
    if leaks:
        add("github_leak_per_hit", min(len(leaks), WEIGHTS["github_leak_cap"] // WEIGHTS["github_leak_per_hit"]),
            f"{len(leaks)} GitHub search hit(s)")
    if typos:
        add("typosquat_per_domain", min(len(typos), WEIGHTS["typosquat_cap"] // WEIGHTS["typosquat_per_domain"]),
            f"{len(typos)} look-alike domain(s)")
    if tls.get("days_until_expiry") is not None and tls["days_until_expiry"] < 30:
        add("tls_expiring_30_days", detail="TLS certificate expires within 30 days")
    if tls.get("hostname_covered") is False:
        add("tls_hostname_mismatch", detail="TLS certificate hostname mismatch")
    bad_ips = [item for item in (report.get("ip_reputation") or [])
               if (item.get("abuse_score") or 0) > 25]
    if bad_ips:
        add("abuseipdb_over_25", min(len(bad_ips), 3), f"{len(bad_ips)} IP(s) above AbuseIPDB score 25")
    if vt.get("found") and (vt.get("malicious_votes") or 0) > 0:
        add("virustotal_malicious_votes", detail="VirusTotal has malicious votes")

    score = min(100, sum(item["points"] for item in signals))
    severity = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {"score": score, "severity": severity, "signals": signals,
            "method": "BlueOSINT weighted heuristic v1"}
