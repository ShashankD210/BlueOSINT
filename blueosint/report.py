import json
import os
import logging
from .http_client import request_post

from .scanner import parse_target


def generate_html_report(report, output_path):
    """
    Embed the report JSON into osint_dashboard.html and write a self-contained
    HTML report that auto-renders on open.
    """
    template_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates", "dashboard.html")
    try:
        with open(template_path, "r", encoding="utf-8") as f:
            html = f.read()
    except Exception as e:
        logging.exception("Could not read dashboard template")
        return

    payload = "const payload = " + json.dumps(report, ensure_ascii=False, default=str).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026") + ";\n"
    html = html.replace("const sample = {", payload + "// sample replaced by report payload\n// const sample = {")
    html = html.replace("document.getElementById('sampleBtn').addEventListener('click', () => {\n  render(sample);\n});", "")
    html = html.replace("document.getElementById('renderBtn').addEventListener('click', () => {\n  tryRender(document.getElementById('jsonInput').value);\n});", "window.addEventListener('DOMContentLoaded', () => render(payload));")

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        print(f"[*] HTML report written to {output_path}")
    except Exception as e:
        logging.exception("Could not write HTML report")


# ---------------------------------------------------------------------------
# Module 13: Change detection & webhook alerting (for scheduled/cron runs)
# ---------------------------------------------------------------------------
def diff_reports(old_report, new_report):
    """
    Compare two report dicts (typically yesterday's --output vs today's)
    and return only what's new: newly seen subdomains, new breaches, new
    Shodan-indexed services, new GitHub leak hits, and newly registered
    typosquats. Designed so a cron job can alert on genuinely new
    findings instead of re-alerting on the same steady-state exposure
    every run.
    """
    changes = {}

    old_subs = set(old_report.get("subdomains") or [])
    new_subs = set(new_report.get("subdomains") or [])
    changes["new_subdomains"] = sorted(new_subs - old_subs)

    old_breach_names = {b.get("Name") for b in (old_report.get("breach_check", {}) or {}).get("breaches") or []}
    new_breach_list = (new_report.get("breach_check", {}) or {}).get("breaches") or []
    changes["new_breaches"] = [b for b in new_breach_list if b.get("Name") not in old_breach_names]

    old_shodan = {(h.get("ip"), h.get("port")) for h in (old_report.get("shodan") or [])}
    new_shodan_list = new_report.get("shodan") or []
    changes["new_shodan_services"] = [h for h in new_shodan_list if (h.get("ip"), h.get("port")) not in old_shodan]

    old_gh = {(g.get("repo"), g.get("path")) for g in (old_report.get("github_leaks") or [])}
    new_gh_list = new_report.get("github_leaks") or []
    changes["new_github_leaks"] = [g for g in new_gh_list if (g.get("repo"), g.get("path")) not in old_gh]

    old_typos = set(old_report.get("typosquats") or [])
    new_typos = set(new_report.get("typosquats") or [])
    changes["new_typosquats"] = sorted(new_typos - old_typos)

    changes["has_new_findings"] = any(v for v in changes.values() if isinstance(v, list))
    return changes


def send_webhook_alert(webhook_url, domain, changes, timeout=10):
    """
    POST a summary of new findings to a webhook (Slack/Teams incoming
    webhooks accept this simple {"text": ...} shape; adapt as needed for
    other systems). Only called when diff_reports finds something new.
    """
    from urllib.parse import urlparse
    parsed = urlparse(webhook_url)
    if (parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None):
        logging.error("Webhook URL must be an absolute HTTPS URL")
        return False
    lines = [f"OSINT change alert for *{domain}*:"]
    if changes["new_subdomains"]:
        lines.append(f"- {len(changes['new_subdomains'])} new subdomain(s): {', '.join(changes['new_subdomains'][:10])}")
    if changes["new_breaches"]:
        lines.append(f"- {len(changes['new_breaches'])} new breach(es): {', '.join(b.get('Name','?') for b in changes['new_breaches'])}")
    if changes["new_shodan_services"]:
        lines.append(f"- {len(changes['new_shodan_services'])} new indexed service(s) on Shodan")
    if changes["new_github_leaks"]:
        lines.append(f"- {len(changes['new_github_leaks'])} new potential leaked-secret hit(s) on GitHub")
    if changes["new_typosquats"]:
        lines.append(f"- {len(changes['new_typosquats'])} new registered typosquat(s): {', '.join(changes['new_typosquats'][:10])}")

    payload = {"text": "\n".join(lines)}
    try:
        resp = request_post(webhook_url, json=payload, timeout=timeout)
        resp.raise_for_status()
        logging.info("Webhook alert sent")
        return True
    except Exception as e:
        logging.exception("Webhook alert failed")
        return False
