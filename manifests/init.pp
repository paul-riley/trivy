# @summary Installs Trivy and (optionally) scans the host on a schedule.
#
# Defaults come from the module's own Hiera data (`data/`); override any `trivy::*` key in your
# own Hiera. The scan writes `<report_dir>/<certname>.json`.
#
# @param version Trivy release to install (no leading v)
# @param os_tag Release asset OS tag (`Linux` / `windows`); set per OS in module data
# @param archive_ext Release asset extension; set per OS in module data
# @param install_dir Directory Trivy is installed under; set per OS in module data
# @param report_dir Directory the scan report is written to; set per OS in module data
# @param scan_target Path passed to `trivy rootfs`; set per OS in module data
# @param download_url Override the release URL (mirrors / air-gapped sites)
# @param manage_report_dir Create and manage `report_dir` as a File resource (default). Set false when it is a shared mount (e.g. NFS)
#   that another node creates. The scan fails if the directory does not exist.
# @param manage_scan Create the scheduled host scan
# @param scan_time Daily scan time, `HH:MM`
# @param scan_extra_args Extra arguments for `trivy rootfs`
#
# @example
#   include trivy
#
class trivy (
  String[1] $version,
  String[1] $os_tag,
  String[1] $archive_ext,
  Stdlib::Absolutepath $install_dir,
  Stdlib::Absolutepath $report_dir,
  String[1] $scan_target,
  Optional[String[1]] $download_url = undef,
  Boolean $manage_report_dir        = true,
  Boolean $manage_scan              = true,
  Pattern[/^([01]\d|2[0-3]):[0-5]\d$/] $scan_time = '02:00',
  Array[String] $scan_extra_args    = [],
) {
  $windows = $facts['kernel'] == 'windows'
  $arch = $facts['os']['architecture'] ? {
    /^(aarch64|arm64)$/ => 'ARM64',
    default             => '64bit',
  }
  $url = pick($download_url, "https://github.com/aquasecurity/trivy/releases/download/v${version}/trivy_${version}_${os_tag}-${arch}.${archive_ext}")
  $version_dir = "${install_dir}/${version}"
  $bin_path = $windows ? {
    true    => "${version_dir}/trivy.exe",
    default => '/usr/local/bin/trivy',
  }

  contain trivy::install
  if $manage_scan {
    contain trivy::scan
    Class['trivy::install'] -> Class['trivy::scan']
  }
}
