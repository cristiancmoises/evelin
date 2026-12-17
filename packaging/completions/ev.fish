# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
# Completion only: the operator's ev wrapper and configuration stay in place.
complete -c ev -w evelin-client

function __evelin_profile_names
    for config in $HOME/.evelin/*.toml
        string replace -r '^.*/([^/]+)\.toml$' '$1' -- $config
    end
end

complete -c ev -n 'functions -q ev' -a '(__evelin_profile_names)' -d 'Existing Evelin profile'
