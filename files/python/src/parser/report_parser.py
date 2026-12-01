import json
import logging
import socket

logger = logging.getLogger("transformer")

# Trivy severities -> Vulnerability Remediation API severities.
# UNKNOWN has no equivalent and is skipped.
SEVERITY_MAPPING = {
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}

# Preferred CVSS sources, most authoritative first; any other source is used as a fallback.
CVSS_SOURCE_ORDER = ("nvd", "redhat", "ghsa")


def pick_cvss(cvss):
    """
    Choose a (score, version) pair from a Trivy ``CVSS`` mapping.

    Prefers CVSS v3 over v2, and NVD over other sources.
    """
    if not isinstance(cvss, dict) or not cvss:
        return 0.0, ""
    sources = [s for s in CVSS_SOURCE_ORDER if s in cvss] + [
        s for s in cvss if s not in CVSS_SOURCE_ORDER
    ]
    for key, version in (("V3Score", "3.0"), ("V2Score", "2.0")):
        for source in sources:
            score = (cvss.get(source) or {}).get(key)
            if score:
                return float(score), version
    return 0.0, ""


def resolve_ip(hostname):
    """Best-effort IP lookup. Trivy reports carry no host address."""
    try:
        return socket.gethostbyname(hostname)
    except OSError:
        return ""


def parse_host_report(hostname, doc, only_fixable=True):
    """
    Convert one Trivy JSON document into a Vulnerability Remediation ``ReportHost`` dict.

    Trivy emits one record per (CVE, package). Records are grouped by CVE so that each
    vulnerability lists every package that needs updating.
    """
    by_cve = {}
    for result in doc.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            cve = v.get("VulnerabilityID")
            severity = SEVERITY_MAPPING.get((v.get("Severity") or "").upper())
            if not cve or severity is None:
                continue
            fixed = v.get("FixedVersion")
            if only_fixable and not fixed:
                continue
            entry = by_cve.get(cve)
            if entry is None:
                score, version = pick_cvss(v.get("CVSS"))
                entry = by_cve[cve] = {
                    "name": v.get("Title") or cve,
                    "summary": v.get("Description") or "No description available",
                    "solution": "No solution available",
                    "severity": severity,
                    "cvss_score": score,
                    "cvss_version": version,
                    "packages": [],
                    "cves": [cve],
                }
            pkg = v.get("PkgName")
            if pkg and pkg not in entry["packages"]:
                entry["packages"].append(pkg)
            if fixed:
                entry["solution"] = f"Update {pkg or 'the affected package'} to version {fixed} or later."
    return {
        "hostname": hostname,
        "ipaddress": resolve_ip(hostname),
        "vulnerabilities": list(by_cve.values()),
    }


def parse_reports(reports, only_fixable=True):
    """
    Parse a list of ``(path, hostname, timestamp)`` tuples from ``get_report_files``.

    Returns ``(hosts, scan_end_timestamp)`` where the timestamp is that of the newest report.
    """
    hosts = []
    for path, hostname, _ in reports:
        try:
            with open(path) as f:
                doc = json.load(f)
            hosts.append(parse_host_report(hostname, doc, only_fixable))
        except Exception as e:
            logger.error(f"Error parsing {path}: {e}")
    scan_end = max((ts for _, _, ts in reports), default=None)
    return hosts, scan_end
