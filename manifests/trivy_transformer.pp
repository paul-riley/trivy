# @summary Sets up the transformer that uploads Trivy reports to PE Vulnerability Remediation.
#
# Requires Puppet Enterprise (Advanced) and a Linux PE infrastructure node (primary, replica or compiler): PE is
# detected through the `pe_server_version` fact, which only infrastructure nodes have. On Puppet Core or other
# platforms the class logs a warning and does nothing, so it is safe to `include` everywhere.
#
# Reads one Trivy JSON report per host (`<hostname>.json`) from `report_dir`, merges them, and
# uploads them as a single scan on a schedule. Getting reports into `report_dir` is up to you
# (see README); if the transformer node also runs `include trivy`, point both at the same path.
#
# @param pe_token_sensitive
#   PE RBAC token (registers the transformer and adds vulnerability results) as a Sensitive value. Use this from Hiera
#   (eyaml); the module's `lookup_options` convert it to Sensitive. Takes priority over `pe_token`.
# @param pe_token
#   The same token as a plain String, e.g. typed into the console as a class parameter. Used only when
#   `pe_token_sensitive` is not set. It is treated as Sensitive inside the module.
#   At least one of `pe_token_sensitive` / `pe_token` is required on Puppet Enterprise.
# @param report_dir Directory of per-host Trivy JSON reports
# @param report_dir_mode Mode used when creating `report_dir` (only if it does not already exist)
# @param only_fixable Skip findings that have no fixed package version
# @param sync_time Daily upload time, `HH:MM`
# @param manage_python Install Python via puppet-python
# @param run_in_venv Run the transformer in a virtualenv
# @param python_version Override the Python version to install
# @param post_body_filepath If set, the upload body is also written to this path (debugging)
#
# @example
#   include trivy::trivy_transformer
#
class trivy::trivy_transformer (
  Stdlib::Absolutepath $report_dir,
  Boolean $only_fixable,
  String[3] $report_dir_mode,
  Pattern[/^([01]\d|2[0-3]):[0-5]\d$/] $sync_time,
  Boolean $manage_python,
  Boolean $run_in_venv,
  Optional[Sensitive[String[1]]] $pe_token_sensitive = undef,
  Optional[String[1]] $pe_token = undef,
  Optional[String[1]] $python_version = undef,
  String $post_body_filepath          = '',
) {
  # pe_server_version is a fact set on PE infrastructure nodes (it is NOT in $server_facts)
  $is_pe = $facts['pe_server_version'] != undef

  if !$is_pe {
    warning('trivy::trivy_transformer: Puppet Enterprise (Vulnerability Remediation) not detected; skipping.')
  } elsif $facts['kernel'] != 'Linux' {
    warning("trivy::trivy_transformer: the transformer node must be Linux (this is ${facts['kernel']}); skipping.")
  } elsif $pe_token_sensitive == undef and $pe_token == undef {
    fail('trivy::trivy_transformer: set pe_token_sensitive (Hiera) or pe_token (class parameter) when running on Puppet Enterprise')
  } else {
    $install_path = '/opt/puppetlabs/trivy-transformer'
    # pe_token_sensitive wins over pe_token; either way the value is Sensitive from here on.
    $token = $pe_token_sensitive ? {
      undef   => Sensitive($pe_token),
      default => $pe_token_sensitive,
    }

    if $manage_python {
      # RHEL 8 python3 is 3.6 (EOL); use 3.9 from the default repos.
      if $python_version == undef {
        if $facts['os']['family'] == 'RedHat' and $facts['os']['release']['major'] == '8' {
          $python_version_install_string = 'python39'
          $python_version_install = '3.9'
        } else {
          $python_version_install_string = '3'
          $python_version_install = 'system'
        }
      } else {
        $python_version_install_string = $python_version
        $python_version_install = 'system'
      }

      class { 'python':
        ensure              => 'present',
        manage_venv_package => true,
        venv                => 'present',
        version             => $python_version_install_string,
      }
    } else {
      $python_version_install = 'system'
    }

    file { ['/opt/puppetlabs', $install_path, "${install_path}/python"]:
      ensure => directory,
    }

    # Created with mkdir (not a File resource) so it can coexist with trivy::scan on the same node
    # and with a shared mount whose contents/ownership another system controls.
    exec { "mkdir -p -m ${report_dir_mode} ${report_dir}":
      path    => ['/bin', '/usr/bin'],
      creates => $report_dir,
    }

    file { "${install_path}/python/src":
      ensure  => directory,
      recurse => remote,
      replace => true,
      source  => 'puppet:///modules/trivy/python/src',
      require => File[$install_path],
    }

    file { "${install_path}/python/requirements.txt":
      source  => 'puppet:///modules/trivy/python/requirements.txt',
      require => File["${install_path}/python/src"],
    }

    if $run_in_venv {
      python::pyvenv { 'trivy-transformer-env':
        ensure     => present,
        version    => $python_version_install,
        systempkgs => true,
        venv_dir   => "${install_path}/python/env",
        require    => $manage_python ? { true => Class['python'], default => undef },
      }
      $python_path = "${install_path}/python/env/bin/python3"
      python::requirements { "${install_path}/python/requirements.txt":
        virtualenv => "${install_path}/python/env",
        require    => [File["${install_path}/python/requirements.txt"], Python::Pyvenv['trivy-transformer-env']],
      }
    } else {
      $python_path = '/usr/bin/python3'
      python::requirements { "${install_path}/python/requirements.txt":
        require => File["${install_path}/python/requirements.txt"],
      }
    }

    systemd::timer { 'trivy-transformer.timer':
      ensure          => present,
      service_unit    => 'trivy-transformer.service',
      service_content => "[Service]\nType=oneshot\nExecStart=${python_path} ${install_path}/python/src/main.py\n",
      timer_content   => "[Timer]\nOnCalendar=*-*-* ${sync_time}:00\nPersistent=true\nUnit=trivy-transformer.service\n",
      active          => true,
      enable          => true,
      require         => [File[$install_path], File["${install_path}/python/config.ini"]],
    }

    # config.ini holds the PE token; node_encrypt keeps it out of reports/logs.
    file { "${install_path}/python/config.ini":
      ensure  => file,
      content => epp('trivy/config.epp', {
        'sync_time'          => $sync_time,
        'python_path'        => $python_path,
        'cert_name'          => $trusted['certname'],
        'pe_token'           => $token,
        'pe_host'            => $server_facts['servername'],
        'transformer_id'     => fqdn_uuid($facts['networking']['fqdn']),
        'report_dir'         => $report_dir,
        'only_fixable'       => $only_fixable,
        'post_body_filepath' => $post_body_filepath,
      }).node_encrypt::secret,
      require => File[$install_path],
    }
  }
}
