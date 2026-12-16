import json
import logging
import re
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


# Bootable RPM packages only. Tools, headers and user-space libraries are independent.
RPM_KERNEL_PACKAGES = {"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra"}
DEB_KERNEL = re.compile(r"linux-(?:image(?:-unsigned)?|modules(?:-extra)?)-(\d+\.\d+\.\d+-\d+[-.][\w.+-]+)")


def inactive_kernel_packages(result, release):
    """Return exact inactive package identities only after matching the booted image."""
    if not release or result.get("Class") != "os-pkgs":
        return set()
    packages = result.get("Packages") or []
    installed = set()
    active = False
    for pkg in packages:
        name = pkg.get("Name") or ""
        if name in RPM_KERNEL_PACKAGES:
            if not all(pkg.get(k) for k in ("Version", "Release", "Arch")):
                continue
            version = f"{pkg['Version']}-{pkg['Release']}"
            if f"{version}.{pkg['Arch']}" == release:
                active |= name in ("kernel", "kernel-core")
            elif not release.startswith(version + "."):
                installed.add((name, version))
        elif result.get("Type") in ("debian", "ubuntu"):
            match = DEB_KERNEL.fullmatch(name)
            if match and match[1] == release:
                active |= name.startswith("linux-image-")
            elif match and pkg.get("Version"):
                installed.add((name, pkg["Version"]))
    return installed if active else set()


def parse_host_report(hostname, doc, patch_fix_exists=True, running_kernel=None):
    """
    Convert one Trivy JSON document into a Vulnerability Remediation ``ReportHost`` dict.

    Trivy emits one record per (CVE, package). Records are grouped by CVE so that each
    vulnerability lists every package that needs updating.
    """
    by_cve = {}
    for result in doc.get("Results") or []:
        inactive = inactive_kernel_packages(result, running_kernel)
        for v in result.get("Vulnerabilities") or []:
            if (v.get("PkgName"), v.get("InstalledVersion")) in inactive:
                continue
            cve = v.get("VulnerabilityID")
            severity = SEVERITY_MAPPING.get((v.get("Severity") or "").upper())
            if not cve or severity is None:
                continue
            fixed = v.get("FixedVersion")
            if patch_fix_exists and not fixed:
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


def parse_reports(reports, patch_fix_exists=True, kernels=None, updates=None):
    """
    Parse a list of ``(path, hostname, timestamp)`` tuples from ``get_report_files``.

    Returns ``(hosts, scan_end_timestamp)`` where the timestamp is that of the newest report.
    """
    hosts = []
    for path, hostname, _ in reports:
        try:
            with open(path) as f:
                doc = json.load(f)
            host = parse_host_report(hostname, doc, patch_fix_exists, (kernels or {}).get(hostname))
            # PE requires the entire package set for this CVE on this specific node.
            # None disables filtering. An empty inventory means no available updates.
            if updates is not None:
                available = updates.get(hostname, set())
                host["vulnerabilities"] = [
                    finding for finding in host["vulnerabilities"]
                    if finding["packages"] and available.issuperset(finding["packages"])
                ]
            hosts.append(host)
        except Exception as e:
            logger.error(f"Error parsing {path}: {e}")
    scan_end = max((ts for _, _, ts in reports), default=None)
    return hosts, scan_end
