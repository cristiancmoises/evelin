# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
Gem::Specification.new do |s|
  s.name        = 'evelin'
  s.version     = '1.4.0'
  s.summary     = 'Ruby SDK for the evelin post-quantum secure communication protocol'
  s.description = 'Bindings to libevelin via stdlib Fiddle (no native build).'
  s.authors     = ['SecurityOps']
  s.email       = 'sac@securityops.co'
  s.files       = ['lib/evelin.rb', 'README.md']
  s.homepage    = 'https://securityops.co/evelin'
  s.license     = 'AGPL-3.0-or-later'
  s.required_ruby_version = '>= 2.7'
end
