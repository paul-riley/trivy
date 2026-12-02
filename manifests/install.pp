# @summary Downloads and installs the Trivy binary. Private: use `include trivy`.
#
# @api private
class trivy::install {
  assert_private()

  $url         = $trivy::url
  $version     = $trivy::version
  $install_dir = $trivy::install_dir
  $version_dir = $trivy::version_dir

  if $trivy::windows {
    $win_dir  = regsubst($version_dir, '/', '\\', 'G')
    $win_tmp  = "${win_dir}.zip"

    file { $install_dir:
      ensure => directory,
    }

    if $trivy::manage_report_dir {
      file { $trivy::report_dir:
        ensure => directory,
      }
    }

    exec { "install-trivy-${version}":
      provider => powershell,
      command  => @("PS"/L$),
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        \$ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -UseBasicParsing -Uri '${url}' -OutFile '${win_tmp}'
        Expand-Archive -Force -Path '${win_tmp}' -DestinationPath '${win_dir}'
        Remove-Item -Force '${win_tmp}'
        | PS
      creates  => $trivy::bin_path,
      require  => File[$install_dir],
    }
  } else {
    file { [$install_dir, $version_dir]:
      ensure => directory,
    }

    archive { "/tmp/trivy-${version}.${trivy::archive_ext}":
      ensure       => present,
      source       => $url,
      extract      => true,
      extract_path => $version_dir,
      creates      => "${version_dir}/trivy",
      cleanup      => true,
      require      => File[$version_dir],
    }

    file { $trivy::bin_path:
      ensure  => link,
      target  => "${version_dir}/trivy",
      require => Archive["/tmp/trivy-${version}.${trivy::archive_ext}"],
    }
  }
}
