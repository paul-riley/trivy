# @summary Schedules a daily `trivy rootfs` scan that writes a JSON report. Private: use `include trivy`.
#
# The report is written to a temp file and renamed, so a reader never sees a half-written report.
#
# @api private
class trivy::scan {
  assert_private()

  $report_dir = $trivy::report_dir
  $report     = "${report_dir}/${trusted['certname']}.json"

  if $trivy::windows {
    $script = "${trivy::install_dir}/scan.ps1"

    file { $script:
      ensure  => file,
      content => epp('trivy/scan.ps1.epp', {
        'bin'    => regsubst($trivy::bin_path, '/', '\\', 'G'),
        'target' => regsubst($trivy::scan_target, '/', '\\', 'G'),
        'report' => regsubst($report, '/', '\\', 'G'),
        'args'   => $trivy::scan_extra_args,
      }),
    }

    scheduled_task { 'trivy-host-scan':
      ensure    => present,
      command   => "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      arguments => "-NoProfile -ExecutionPolicy Bypass -File \"${regsubst($script, '/', '\\', 'G')}\"",
      user      => 'SYSTEM',
      trigger   => {
        'schedule'   => 'daily',
        'start_time' => $trivy::scan_time,
      },
      require   => [File[$script], Exec["install-trivy-${trivy::version}"]],
    }
  } else {
    $script = '/usr/local/sbin/trivy-host-scan'

    if $trivy::manage_report_dir {
      file { $report_dir:
        ensure => directory,
        mode   => '0750',
        before => Systemd::Timer['trivy-host-scan.timer'],
      }
    }

    file { $script:
      ensure  => file,
      mode    => '0750',
      content => epp('trivy/scan.sh.epp', {
        'bin'    => $trivy::bin_path,
        'target' => $trivy::scan_target,
        'report' => $report,
        'args'   => $trivy::scan_extra_args,
      }),
    }

    systemd::timer { 'trivy-host-scan.timer':
      ensure          => present,
      service_unit    => 'trivy-host-scan.service',
      service_content => "[Service]\nType=oneshot\nExecStart=${script}\n",
      timer_content   => "[Timer]\nOnCalendar=*-*-* ${trivy::scan_time}:00\nRandomizedDelaySec=30m\nPersistent=true\nUnit=trivy-host-scan.service\n",
      active          => true,
      enable          => true,
      require         => [File[$script], File[$trivy::bin_path]],
    }
  }
}
