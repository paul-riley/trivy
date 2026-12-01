#!/opt/puppetlabs/puppet/bin/ruby
# frozen_string_literal: true

require 'json'
require 'open3'
require 'puppet'

def run_transformer
  # run transformer service
  cmd = ['systemctl', 'start', 'trivy-transformer']
  _, stderr, status = Open3.capture3(*cmd)
  raise Puppet::Error, "Unable to execute trivy-transformer.service. stderr: #{stderr}" if status != 0

  # log last 10 lines of output.
  cmd = ['journalctl', '-u', 'trivy-transformer', '-n10', '--no-pager']
  stdout, stderr, status = Open3.capture3(*cmd)
  raise Puppet::Error, "Unable to execute trivy-transformer.service. stderr: #{stderr}" if status != 0

  { status: stdout.strip }
end

begin
  result = run_transformer
  puts result.to_json
  exit 0
rescue Puppet::Error => e
  puts({ status: 'failure', error: e.message }.to_json)
  exit 1
end
