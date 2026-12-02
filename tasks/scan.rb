#!/opt/puppetlabs/puppet/bin/ruby
# frozen_string_literal: true

require 'json'
require 'open3'

UNIT = 'trivy-host-scan.service'
SCRIPT = ENV.fetch('TRIVY_SCAN_SCRIPT', '/usr/local/sbin/trivy-host-scan')

def run(*cmd)
  Open3.capture3(*cmd)
end

def fail_with(message, extra = {})
  puts(extra.merge(status: 'failure', error: message).to_json)
  exit 1
end

def report_path
  # trivy::scan writes `report="<path>"` into the scan script.
  File.read(SCRIPT)[%r{^report="([^"]+)"}, 1]
rescue Errno::ENOENT
  nil
end

def journal_tail
  out, = run('journalctl', '-u', UNIT, '-n', '15', '--no-pager', '-o', 'cat')
  out.strip.lines.last(15).join
end

params = begin
  JSON.parse($stdin.read)
rescue JSON::ParserError
  {}
end
wait = params.fetch('wait', true) != false

_, _, status = run('systemctl', 'cat', UNIT)
fail_with("#{UNIT} not found. Is `include trivy` applied to this node (and trivy::manage_scan true)?") unless status.success?

path = report_path
started = Time.now
cmd = ['systemctl', 'start'] + (wait ? [] : ['--no-block']) + [UNIT]
_, stderr, status = run(*cmd)
fail_with("scan failed: #{stderr.strip}", log: journal_tail) unless status.success?

unless wait
  puts({ status: 'started', message: "Scan started in the background. Follow it with: journalctl -fu #{UNIT}", report: path }.to_json)
  exit 0
end

result = { status: 'success', seconds: (Time.now - started).round(1), report: path }
if path && File.exist?(path)
  result[:report_bytes] = File.size(path)
  result[:report_modified] = File.mtime(path).utc.iso8601
  fail_with("report #{path} was not updated by this scan", result) if File.mtime(path) < started - 5
else
  fail_with("scan finished but no report found at #{path.inspect}", result)
end
result[:log] = journal_tail
puts result.to_json
