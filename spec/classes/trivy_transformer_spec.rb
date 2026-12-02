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
    # PE infrastructure nodes have the pe_server_version fact (it is not part of $server_facts)
    let(:facts) { on_supported_os.values.find { |f| f[:os]['family'] == 'Debian' }.merge(pe_server_version: '2026.0.2') }

    context 'without any token' do
      let(:params) { { report_dir: '/srv/trivy-reports' } }

      it { is_expected.to compile.and_raise_error(%r{set pe_token_sensitive .* or pe_token}) }
    end

    context 'with a token' do
      let(:captured) { [] }

      before do
        require File.expand_path('../fixtures/modules/node_encrypt/lib/puppet_x/node_encrypt', __dir__)
        cap = captured
        allow(PuppetX::NodeEncrypt).to receive(:encrypt) { |data, _| cap << data.to_s; '-----BEGIN PKCS7-----stub-----END PKCS7-----' }
        allow(PuppetX::NodeEncrypt).to receive(:decrypt).and_return('stub')
      end

      context 'as pe_token_sensitive' do
        let(:params) { { pe_token_sensitive: sensitive('sensitive-token') } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_systemd__timer('trivy-transformer.timer').with_timer_content(%r{04:00:00}) }
        it { is_expected.to contain_file('/opt/puppetlabs/trivy-transformer/python/config.ini') }
      end

      context 'python handling' do
        let(:params) { { pe_token_sensitive: sensitive('t') } }

        it { is_expected.not_to contain_class('python') }
        it { is_expected.not_to contain_package('python3') }
        it { is_expected.to contain_systemd__timer('trivy-transformer.timer').with_service_content(%r{ExecStart=/usr/bin/python3 /opt/puppetlabs/trivy-transformer/python/src/main.py}) }
      end

      context 'with a custom python_bin' do
        let(:params) { { pe_token_sensitive: sensitive('t'), python_bin: '/usr/bin/python3.9' } }

        it { is_expected.to contain_systemd__timer('trivy-transformer.timer').with_service_content(%r{ExecStart=/usr/bin/python3\.9 }) }
      end

      context 'as a plain pe_token (console)' do
        let(:params) { { pe_token: 'plain-token' } }

        it { is_expected.to compile.with_all_deps }
        it { is_expected.to contain_file('/opt/puppetlabs/trivy-transformer/python/config.ini') }
      end

      context 'with both, pe_token_sensitive wins' do
        let(:params) { { pe_token_sensitive: sensitive('sensitive-token'), pe_token: 'plain-token' } }

        it 'uses the sensitive token only' do
          is_expected.to contain_file('/opt/puppetlabs/trivy-transformer/python/config.ini')
          expect(captured.join).to include('sensitive-token')
          expect(captured.join).not_to include('plain-token')
        end
      end
    end
  end
end
