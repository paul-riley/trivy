# frozen_string_literal: true

require 'spec_helper'

describe 'trivy::trivy_transformer' do
  on_supported_os.each do |os, os_facts|
    context "on #{os} without PE" do
      let(:facts) { os_facts }

      # Puppet Core: must compile and do nothing, so it is safe to include everywhere.
      it { is_expected.to compile.with_all_deps }
      it { is_expected.not_to contain_systemd__timer('trivy-transformer.timer') }
    end
  end

  context 'on Linux with PE' do
    let(:facts) { on_supported_os.values.find { |f| f[:os]['family'] == 'Debian' } }
    let(:server_facts_hash) { super().merge('pe_server_version' => '2025.3.0') }

    context 'without pe_token' do
      # rspec-puppet caches catalogs by facts+params only (not server facts), so params must differ
      # from the non-PE examples above or a cached non-PE catalog is reused.
      let(:params) { { report_dir: '/srv/trivy-reports' } }

      it { is_expected.to compile.and_raise_error(%r{pe_token must be set}) }
    end

    context 'with pe_token' do
      let(:params) { { pe_token: sensitive('token') } }

      before do
        require File.expand_path('../fixtures/modules/node_encrypt/lib/puppet_x/node_encrypt', __dir__)
        allow(PuppetX::NodeEncrypt).to receive(:encrypt).and_return('-----BEGIN PKCS7-----stub-----END PKCS7-----')
        allow(PuppetX::NodeEncrypt).to receive(:decrypt).and_return('stub')
      end

      it { is_expected.to compile.with_all_deps }
      it { is_expected.to contain_systemd__timer('trivy-transformer.timer').with_timer_content(%r{04:00:00}) }
      it { is_expected.to contain_file('/opt/puppetlabs/trivy-transformer/python/config.ini') }
    end
  end
end
