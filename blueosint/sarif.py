"""SARIF 2.1.0 export for BlueOSINT's heuristic posture findings."""
import json


def report_findings(report):
    findings = []
    dns = report.get("dns") or {}
    tls = report.get("tls") or {}
    if dns.get("SPF_present") is False:
        findings.append(("BLUEOSINT001", "Missing SPF record", "warning",
                         "No SPF TXT record was detected for the target domain."))
    if dns.get("DMARC_present") is False:
        findings.append(("BLUEOSINT002", "Missing DMARC record", "warning",
                         "No DMARC record was detected for the target domain."))
    for breach in ((report.get("breach_check") or {}).get("breaches") or []):
        findings.append(("BLUEOSINT003", "Breach exposure", "error",
                         "The checked email address appears in breach: " + str(breach.get("Name", "unknown"))))
    for leak in report.get("github_leaks") or []:
        findings.append(("BLUEOSINT004", "Potential GitHub secret exposure", "error",
                         "Public code search matched " + str(leak.get("repo", "unknown")) + "/" + str(leak.get("path", "unknown"))))
    for domain in report.get("typosquats") or []:
        findings.append(("BLUEOSINT005", "Registered look-alike domain", "warning",
                         "Registered look-alike candidate: " + str(domain)))
    if tls.get("days_until_expiry") is not None and tls["days_until_expiry"] < 30:
        findings.append(("BLUEOSINT006", "TLS certificate expiring", "warning",
                         "TLS certificate expires in " + str(tls["days_until_expiry"]) + " day(s)."))
    if tls.get("hostname_covered") is False:
        findings.append(("BLUEOSINT007", "TLS hostname mismatch", "error",
                         "The certificate does not cover the requested hostname."))
    for item in report.get("ip_reputation") or []:
        if (item.get("abuse_score") or 0) > 25:
            findings.append(("BLUEOSINT008", "IP abuse reputation", "warning",
                             "IP " + str(item.get("ip")) + " has AbuseIPDB score " + str(item.get("abuse_score")) + "."))

    return findings


def build_sarif(report):
    """Build a valid SARIF 2.1.0 document without external dependencies."""
    findings = report_findings(report)
    rules = {}
    results = []
    for rule_id, title, level, message in findings:
        rules[rule_id] = {"id": rule_id, "name": title,
                          "shortDescription": {"text": title}}
        results.append({"ruleId": rule_id, "level": level,
                        "message": {"text": message}})
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "BlueOSINT",
                                           "informationUri": "https://github.com/ShashankD210/BlueOSINT",
                                           "rules": list(rules.values())}},
                      "results": results}]}


def write_sarif(report, output_path):
    with open(output_path, "w", encoding="utf-8") as stream:
        json.dump(build_sarif(report), stream, indent=2)
