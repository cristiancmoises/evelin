# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
complete -c evelin-server -s h -l help -d 'Show help'
complete -c evelin-server -s V -l version -d 'Show version'
complete -c evelin-server -s c -l config -r -F -d 'Server configuration file'
complete -c evelin-server -l check -d 'Validate configuration without listening'
complete -c evelin-server -l init -d 'Initialize a missing server identity'
complete -c evelin-server -l install-systemd-override -d 'Install the explicitly requested management override'
