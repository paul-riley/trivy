import json
import pytest

from parser.report_parser import parse_host_report, parse_reports, pick_cvss
from parser.file_helper import get_report_files, parse_created_at


def vuln(cve, pkg, fixed="1.2.3", severity="HIGH", **extra):
    v = {
        "VulnerabilityID": cve,
        "PkgName": pkg,
        "InstalledVersion": "1.0.0",
        "FixedVersion": fixed,
        "Severity": severity,
        "Title": f"title {cve}",
        "Description": f"desc {cve}",
        "CVSS": {"nvd": {"V3Score": 7.5, "V2Score": 5.0}},
    }
    v.update(extra)
    return v


def report(*vulns, created="2025-01-02T03:04:05.123456789Z"):
    return {
        "SchemaVersion": 2,
        "CreatedAt": created,
        "Results": [{"Target": "ubuntu", "Class": "os-pkgs", "Vulnerabilities": list(vulns)}],
    }


@pytest.fixture(autouse=True)
def no_dns(monkeypatch):
    monkeypatch.setattr("parser.report_parser.resolve_ip", lambda h: "192.0.2.1")


def test_maps_fields():
    host = parse_host_report("web1", report(vuln("CVE-2024-0001", "openssl")))
    assert host["hostname"] == "web1"
    assert host["ipaddress"] == "192.0.2.1"
    (v,) = host["vulnerabilities"]
    assert v["cves"] == ["CVE-2024-0001"]
    assert v["packages"] == ["openssl"]
    assert v["severity"] == "high"
    assert v["cvss_score"] == 7.5 and v["cvss_version"] == "3.0"
    assert v["name"] == "title CVE-2024-0001"
    assert "1.2.3" in v["solution"]


def test_groups_packages_by_cve():
    host = parse_host_report("h", report(vuln("CVE-1", "libssl3"), vuln("CVE-1", "openssl"), vuln("CVE-2", "curl")))
    by_cve = {v["cves"][0]: v for v in host["vulnerabilities"]}
    assert by_cve["CVE-1"]["packages"] == ["libssl3", "openssl"]
    assert by_cve["CVE-2"]["packages"] == ["curl"]


def test_patch_fix_exists_filters_unfixed():
    doc = report(vuln("CVE-1", "a", fixed=""), vuln("CVE-2", "b"))
    assert [v["cves"][0] for v in parse_host_report("h", doc)["vulnerabilities"]] == ["CVE-2"]
    assert len(parse_host_report("h", doc, patch_fix_exists=False)["vulnerabilities"]) == 2


def test_unknown_severity_skipped():
    assert parse_host_report("h", report(vuln("CVE-1", "a", severity="UNKNOWN")))["vulnerabilities"] == []


def test_handles_missing_results_and_vulnerabilities():
    assert parse_host_report("h", {"SchemaVersion": 2})["vulnerabilities"] == []
    assert parse_host_report("h", {"Results": [{"Target": "x"}]})["vulnerabilities"] == []


def test_pick_cvss_prefers_v3_then_nvd_then_v2():
    assert pick_cvss({"redhat": {"V3Score": 6.0}, "nvd": {"V3Score": 7.0}}) == (7.0, "3.0")
    assert pick_cvss({"nvd": {"V2Score": 4.0}, "redhat": {"V3Score": 6.0}}) == (6.0, "3.0")
    assert pick_cvss({"nvd": {"V2Score": 4.0}}) == (4.0, "2.0")
    assert pick_cvss({}) == (0.0, "")
    assert pick_cvss(None) == (0.0, "")


def test_parse_created_at():
    assert parse_created_at("2025-01-02T03:04:05.123456789Z") == 1735787045
    assert parse_created_at("2025-01-02T03:04:05Z") == 1735787045
    assert parse_created_at("garbage") is None
    assert parse_created_at(None) is None


def test_get_report_files_and_parse(tmp_path):
    (tmp_path / "web1.json").write_text(json.dumps(report(vuln("CVE-1", "a"), created="2025-01-02T03:04:05Z")))
    (tmp_path / "db1.json").write_text(json.dumps(report(vuln("CVE-2", "b"), created="2025-01-03T03:04:05Z")))
    (tmp_path / "other.json").write_text(json.dumps({"foo": "bar"}))
    (tmp_path / "broken.json").write_text("{not json")
    (tmp_path / "notes.txt").write_text("hi")

    reports = get_report_files(str(tmp_path))
    assert sorted(h for _, h, _ in reports) == ["db1", "web1"]

    hosts, scan_end = parse_reports(reports)
    assert sorted(h["hostname"] for h in hosts) == ["db1", "web1"]
    assert scan_end == 1735873445  # newest report


def test_missing_directory_returns_empty(tmp_path):
    assert get_report_files(str(tmp_path / "nope")) == []
    assert parse_reports([]) == ([], None)


def test_hostname_is_the_certname_from_the_file_name(tmp_path):
    # Each node's scan writes <certname>.json; the certname (which contains dots) becomes the hostname.
    (tmp_path / "web1.example.com.json").write_text(json.dumps(report(vuln("CVE-1", "a"))))
    (tmp_path / ".web2.example.com.json.tmp").write_text(json.dumps(report(vuln("CVE-2", "b"))))  # in-progress write, ignored
    reports = get_report_files(str(tmp_path))
    assert [h for _, h, _ in reports] == ["web1.example.com"]
    hosts, _ = parse_reports(reports)
    assert [h["hostname"] for h in hosts] == ["web1.example.com"]


def kernel_report():
    doc = report(
        vuln("CVE-old", "kernel-core", InstalledVersion="6.12.0-1.el10"),
        vuln("CVE-mixed", "kernel-modules", InstalledVersion="6.12.0-1.el10"),
        vuln("CVE-mixed", "openssl"),
        vuln("CVE-active", "kernel-core", InstalledVersion="6.12.0-2.el10"),
        vuln("CVE-new", "kernel-core", InstalledVersion="6.12.0-3.el10"),
        vuln("CVE-tools", "kernel-tools", InstalledVersion="6.12.0-1.el10"),
    )
    doc["Results"][0].update(
        Type="alma",
        Packages=[
            {"Name": name, "Version": "6.12.0", "Release": f"{n}.el10", "Arch": "x86_64"}
            for name in ("kernel-core", "kernel-modules", "kernel-tools")
            for n in (1, 2, 3)
        ],
    )
    return doc


def test_filters_inactive_kernels_before_grouping():
    findings = parse_host_report("h", kernel_report(), running_kernel="6.12.0-2.el10.x86_64")["vulnerabilities"]
    assert {v["cves"][0]: v["packages"] for v in findings} == {
        "CVE-active": ["kernel-core"],
        "CVE-mixed": ["openssl"],
        "CVE-tools": ["kernel-tools"],
    }


@pytest.mark.parametrize("release", [None, "unknown", "6.12.0-2.el10.aarch64"])
def test_unverified_running_kernel_keeps_all_packages(release):
    doc = kernel_report()
    assert len(parse_host_report("h", doc, running_kernel=release)["vulnerabilities"]) == 5


def test_debian_versioned_images():
    images = ["linux-image-6.1.0-28-amd64", "linux-image-6.1.0-29-amd64"]
    doc = report(*(vuln("CVE-1", name) for name in images))
    doc["Results"][0].update(Type="debian", Packages=[{"Name": name, "Version": "1.0.0"} for name in images])
    assert parse_host_report("h", doc, running_kernel="6.1.0-29-amd64")["vulnerabilities"][0]["packages"] == images[1:]


def test_each_report_uses_its_own_certname(tmp_path):
    paths = []
    for name in ("first", "second", "unknown"):
        path = tmp_path / (name + ".json")
        path.write_text(json.dumps(kernel_report()))
        paths.append((path, name, 1))
    hosts, _ = parse_reports(paths, kernels={"first": "6.12.0-1.el10.x86_64", "second": "6.12.0-2.el10.x86_64"})
    cves = [{v["cves"][0] for v in h["vulnerabilities"]} for h in hosts]
    assert "CVE-old" in cves[0] and "CVE-active" not in cves[0]
    assert "CVE-active" in cves[1] and "CVE-old" not in cves[1]
    assert len(cves[2]) == 5


@pytest.mark.parametrize("ignore_old", [True, False])
@pytest.mark.parametrize("patchable", [True, False])
def test_independent_filters(tmp_path, ignore_old, patchable):
    paths = []
    for name in ("a", "b", "missing"):
        path = tmp_path / (name + ".json")
        path.write_text(json.dumps(kernel_report()))
        paths.append((path, name, 1))
    kernels = {"a": "6.12.0-2.el10.x86_64"} if ignore_old else {}
    updates = {"a": {"openssl", "kernel-core"}, "b": set()} if patchable else None
    hosts, _ = parse_reports(paths, kernels=kernels, updates=updates)
    cves = [{v["cves"][0] for v in h["vulnerabilities"]} for h in hosts]
    assert ("CVE-old" in cves[0]) == (not ignore_old)
    assert ("CVE-tools" in cves[0]) == (not patchable)
    assert ("CVE-mixed" in cves[0]) == (ignore_old or not patchable)
    assert "CVE-active" in cves[0]
    assert len(cves[1]) == len(cves[2]) == (0 if patchable else 5)
