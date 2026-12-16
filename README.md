# trivy

Installs [Trivy](https://trivy.dev), scans hosts for vulnerabilities, and feeds the results into
Puppet Enterprise Vulnerability Remediation. Works with Puppet Core and Puppet Enterprise.

```puppet
include trivy                            # every node you want scanned
include trivy::trivy_transformer_nfs     # one Linux node, Puppet Enterprise only
```

Defaults ship with the module (`hiera.yaml` + `data/`); override any `trivy::*` key in your own Hiera.
The only value you must supply is the PE token on the transformer node:

```yaml
trivy::trivy_transformer_nfs::pe_token: ENC[PKCS7,...]
```

## Classes

| Class | Where | Does |
|---|---|---|
| `trivy` | Linux (EL, Ubuntu/Debian) and Windows; Puppet Core or PE | installs Trivy, schedules a daily scan, writes `<report_dir>/<certname>.json` |
| `trivy::trivy_transformer_nfs` | one Linux node, **PE only** | reads per-host reports, merges them, uploads to Vulnerability Remediation daily |

`trivy::trivy_transformer_nfs` must go on a PE infrastructure node (it detects PE through the `pe_server_version` fact, which only
infrastructure nodes have). It logs a warning and does nothing on Puppet Core, a regular agent or non-Linux, so it is
safe to include broadly. On PE it fails if `pe_token` is not set.

### Migrating the NFS transformer

Replace `trivy::trivy_transformer` with `trivy::trivy_transformer_nfs` in PE node
groups, role manifests and Hiera keys, including token and report directory
settings. Rename the existing `only_fixable` parameter to `patch_fix_exists`.
Review the new default filters before the next import. The service, timer,
installation directory, scan history and `trivy::run_transformer` task keep
their existing names. The class reads a shared directory and does not mount NFS.

## Data flow

```
each node:  trivy rootfs --format json -> <trivy::report_dir>/<certname>.json
                                 |   (you move the files; see below)
transformer node: <trivy::trivy_transformer_nfs::report_dir>/<hostname>.json -> parse/merge -> PE (TCP/8146)
```

**Moving reports to the transformer node is not handled by this module.** Use a shared mount,
rsync, etc. If the transformer node also runs `include trivy`, set both `report_dir` keys to the
same path. Reports must be named `<hostname>.json` (the scan does this using the certname).

### Transformer filters

The transformer queries PuppetDB on the configured PE host (TCP 8081) using the
node certificate and key already configured for the transformer. It matches each
report filename (minus `.json`) to the Puppet certname. The two filters default to `true` and can be disabled independently.
When both are disabled, no PuppetDB query is made.
The scan command and JSON reports are unchanged.

With `ignore_old_kernels`, before grouping CVEs the transformer excludes inactive standard RPM kernel images
and modules and versioned Debian/Ubuntu images and modules. This includes a new
kernel awaiting reboot. Tools, headers and other packages keep their findings.
The latest Puppet facts describe the last agent run, which may differ from scan
time. If PuppetDB is unavailable, facts are over 24 hours old, or the running
image cannot be matched to the package inventory, the kernel filter removes nothing.

With `pe_adv_patch_available`, a node's grouped CVE is included only if it has at least one
package and every required package is in that node's `pe_patch.package_updates`.
This is separate from `patch_fix_exists`, which checks Trivy's fixed version. An empty
list means no updates. Missing or stale package facts exclude that node's findings
with a warning. If the query fails or no node has usable package facts, the upload
stops to protect the previous results. Filtering changes PE visibility only, not
the underlying vulnerability or the original JSON. Changes take effect on the
next upload with a newer scan timestamp.

## Tasks

| Task | Run on | Does |
|---|---|---|
| `trivy::scan` | any node with `include trivy` | starts the scan service now (same as the daily timer), waits for it, and returns the report path, size and time. `wait=false` starts it in the background. |
| `trivy::run_transformer` | the transformer node | runs the transformer once (register on the first run, then upload every report in `report_dir`). |

## Hiera keys

| Key | Default |
|---|---|
| `trivy::version` | `0.77.0` |
| `trivy::manage_report_dir` | `true` (set `false` for a shared mount such as NFS) |
| `trivy::manage_scan` | `true` |
| `trivy::scan_time` | `02:00` |
| `trivy::scan_extra_args` | `[]` (e.g. `['--skip-db-update']` when air-gapped) |
| `trivy::download_url` | GitHub releases (override for mirrors) |
| `trivy::report_dir`, `install_dir`, `scan_target` | per OS family, in `data/os/` |
| `trivy::trivy_transformer_nfs::pe_token` | none, required on PE |
| `trivy::trivy_transformer_nfs::report_dir` | `/opt/puppetlabs/trivy-transformer/reports` |
| `trivy::trivy_transformer_nfs::patch_fix_exists` | `true` |
| `trivy::trivy_transformer_nfs::pe_adv_patch_available` | `true` |
| `trivy::trivy_transformer_nfs::ignore_old_kernels` | `true` |
| `trivy::trivy_transformer_nfs::sync_time` | `04:00` |

After the first Puppet run on the transformer node: run the task `trivy::run_transformer`,
click **Accept** on the PE vulnerabilities page, then run the task again.

## Field mapping (Trivy -> PE)

`hostname` = file name; `ipaddress` = DNS lookup (Trivy has none); `name` = `Title`;
`summary` = `Description`; `solution` = generated from `PkgName`/`FixedVersion`;
`severity` = `Severity` (UNKNOWN skipped); `cvss_*` = v3 over v2, NVD first;
`packages` = `PkgName`; `cves` = `VulnerabilityID`; scan date = newest `CreatedAt`.

## Python

The transformer uses only the Python standard library (Python 3.7+). This module does **not** install or manage Python
and does not use a virtualenv, so it cannot collide with Python packages your own profiles manage. It runs
`trivy::trivy_transformer_nfs::python_bin` (default `/usr/bin/python3`). On EL8, where `python3` is 3.6, install `python39`
yourself and set `python_bin: /usr/bin/python3.9`.

## Caveats

* Windows: Trivy installs and scans there, but I believe it detects Windows OS patch (KB)
  vulnerabilities poorly or not at all, so results will mostly be application/language packages.
* The transformer itself is Linux only.
* Trivy downloads its vulnerability DB at scan time; air-gapped sites need a mirror and `--skip-db-update`.
* Not yet tested against a real PE instance, nor on a real Windows host.

## Development

```bash
cd files/python && pip install -r requirements.txt pytest && python -m pytest
```
