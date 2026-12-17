#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'evelin'

abort 'usage: hello.rb <identity_path> <pin_list_path> [host] [port]' if ARGV.length < 2
identity, known_hosts = ARGV[0, 2]
host     = ARGV[2] || '127.0.0.1'
port     = (ARGV[3] || 22000).to_i

puts "hello-evelin (Ruby SDK), libevelin #{Evelin.libevelin_version} ABI v#{Evelin::ABI_VERSION[:major]}.#{Evelin::ABI_VERSION[:minor]}"

# The pin file contains independently verified fingerprints, not CLI entries.
c = Evelin::Client.new(identity: identity, known_hosts: known_hosts)
begin
  s = c.connect(host, port)
  begin
    fp = s.peer_fingerprint.bytes.map { |b| '%02x' % b }.join
    warn "peer fingerprint: #{fp}"
    stdout, exit_code = s.run('echo Quantum-secured!')
    print stdout
    puts "[exit=#{exit_code}, #{stdout.bytesize} bytes]"
    exit(exit_code == 0 ? 0 : exit_code)
  ensure
    s.close
  end
ensure
  c.close
end
