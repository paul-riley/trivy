# frozen_string_literal: true

require 'spec_helper'

describe 'trivy' do
  on_supported_os.each do |os, os_facts|
    context "on #{os}" do
      let(:facts) { os_facts }

      it { is_expected.to compile.with_all_deps }
      it { is_expected.to contain_class('trivy::install') }
      it { is_expected.to contain_class('trivy::scan') }

      if os_facts[:kernel] == 'windows'
        it { is_expected.to contain_exec('install-trivy-0.77.0').that_requires('File[C:/ProgramData/trivy]') }
        it { is_expected.to contain_scheduled_task('trivy-host-scan').with_trigger('schedule' => 'daily', 'start_time' => '02:00') }
        it { is_expected.to contain_file('C:/ProgramData/trivy/scan.ps1').with_content(%r{--format json}) }
      else
        it { is_expected.to contain_archive('/tmp/trivy-0.77.0.tar.gz').with_source(%r{trivy_0\.77\.0_Linux-64bit\.tar\.gz$}) }
        it { is_expected.to contain_file('/usr/local/bin/trivy').with_ensure('link') }
        it { is_expected.to contain_file('/usr/local/sbin/trivy-host-scan').with_content(%r{rootfs --scanners vuln --format json}) }
        it { is_expected.to contain_systemd__timer('trivy-host-scan.timer') }
      end
    end
  end

  context 'with overrides' do
    let(:facts) { on_supported_os.values.find { |f| f[:kernel] == 'Linux' } }
    let(:params) { { version: '0.60.0', scan_time: '03:30', scan_extra_args: ['--skip-db-update'] } }

    it { is_expected.to contain_archive('/tmp/trivy-0.60.0.tar.gz') }
    it { is_expected.to contain_file('/usr/local/sbin/trivy-host-scan').with_content(%r{--skip-db-update}) }
    it { is_expected.to contain_systemd__timer('trivy-host-scan.timer').with_timer_content(%r{03:30:00}) }
  end

  context 'with the default report directory (managed)' do
    let(:facts) { on_supported_os.values.find { |f| f[:kernel] == 'Linux' } }

    it { is_expected.to contain_file('/var/lib/trivy-reports').with_ensure('directory') }
    it { is_expected.to contain_file('/usr/local/sbin/trivy-host-scan').with_content(%r{does not exist}) }
  end

  context 'with manage_report_dir => false (shared mount)' do
    let(:facts) { on_supported_os.values.find { |f| f[:kernel] == 'Linux' } }
    let(:params) { { manage_report_dir: false, report_dir: '/var/nfs/packages/trivy' } }

    it { is_expected.to compile.with_all_deps }
    it { is_expected.not_to contain_file('/var/nfs/packages/trivy') }
    it { is_expected.to contain_file('/usr/local/sbin/trivy-host-scan').with_content(%r{/var/nfs/packages/trivy/}) }
  end

  context 'with manage_scan => false' do
    let(:facts) { on_supported_os.values.first }
    let(:params) { { manage_scan: false } }

    it { is_expected.not_to contain_class('trivy::scan') }
  end
end
