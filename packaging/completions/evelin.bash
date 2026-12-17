# SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Evelin-Commercial
_evelin_complete() {
    local current previous choices
    current=${COMP_WORDS[COMP_CWORD]}
    previous=${COMP_WORDS[COMP_CWORD-1]}
    case "$previous" in
        --config|-c) COMPREPLY=(); compopt -o default; return ;;
        --addr|--connect-timeout|--jump|-J|--proxy-command|--mode|--resume-from-bytes)
            COMPREPLY=(); return ;;
    esac
    choices='--help --version --config --verbose --quiet --addr --connect-timeout --jump --proxy-command --forward-agent pipe exec shell cp fixed-export forward reverse-forward socks trust known-hosts print-auth-line help'
    if [[ ${COMP_WORDS[0]} == evelin-server ]]; then
        choices='--help --version --config --check --init --install-systemd-override'
    fi
    mapfile -t COMPREPLY < <(compgen -W "$choices" -- "$current")
    compopt -o default
}
complete -F _evelin_complete evelin-client evelin-server ev
