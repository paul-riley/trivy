# @summary Uploads Trivy reports from an NFS or local directory to PE Vulnerability Remediation.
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
# @param patch_fix_exists Skip findings that have no fixed package version
# @param pe_adv_patch_available Require PE updates for every package in a node-specific finding
# @param ignore_old_kernels Exclude inactive kernel images and modules when the running kernel is known
# @param sync_time Daily upload time, `HH:MM`
# @param python_bin
#   Python 3 interpreter that runs the transformer (needs Python 3.7+; standard library only, nothing is pip-installed).
#   This module does not install or manage Python. On EL8 install python39 yourself and set this to /usr/bin/python3.9.
# @param post_body_filepath If set, the upload body is also written to this path (debugging)
#
# @example
#   include trivy::trivy_transformer_nfs
#
class trivy::trivy_transformer_nfs (
  Stdlib::Absolutepath $report_dir,
  String[3] $report_dir_mode,
  Pattern[/^([01]\d|2[0-3]):[0-5]\d$/] $sync_time,
  Stdlib::Absolutepath $python_bin,
  Boolean $patch_fix_exists = true,
  Boolean $pe_adv_patch_available = true,
  Boolean $ignore_old_kernels = true,
  Optional[Sensitive[String[1]]] $pe_token_sensitive = undef,
  Optional[String[1]] $pe_token = undef,
  Optional[String] $post_body_filepath = undef,
) {
  # pe_server_version is a fact set on PE infrastructure nodes (it is NOT in $server_facts)
  $is_pe = $facts['pe_server_version'] != undef

  if !$is_pe {
    warning('trivy::trivy_transformer_nfs: Puppet Enterprise (Vulnerability Remediation) not detected; skipping.')
  } elsif $facts['kernel'] != 'Linux' {
    warning("trivy::trivy_transformer_nfs: the transformer node must be Linux (this is ${facts['kernel']}); skipping.")
  } elsif $pe_token_sensitive == undef and $pe_token == undef {
    fail('trivy::trivy_transformer_nfs: set pe_token_sensitive (Hiera) or pe_token (class parameter) when running on Puppet Enterprise')
  } else {
    $install_path = '/opt/puppetlabs/trivy-transformer'
    # pe_token_sensitive wins over pe_token; either way the value is Sensitive from here on.
    $token = $pe_token_sensitive ? {
      undef   => Sensitive($pe_token),
      default => $pe_token_sensitive,
    }

    file { [$install_path, "${install_path}/python"]:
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

    $python_path = $python_bin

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
        'sync_time'              => $sync_time,
        'python_path'            => $python_path,
        'cert_name'              => $trusted['certname'],
        'pe_token'               => $token,
        'pe_host'                => $server_facts['servername'],
        'transformer_id'         => fqdn_uuid($facts['networking']['fqdn']),
        'report_dir'             => $report_dir,
        'patch_fix_exists'       => $patch_fix_exists,
        'pe_adv_patch_available' => $pe_adv_patch_available,
        'ignore_old_kernels'     => $ignore_old_kernels,
        'post_body_filepath'     => $post_body_filepath.lest || { '' },
      }).node_encrypt::secret,
      require => File[$install_path],
    }
  }
}
