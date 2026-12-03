#!/usr/bin/env sh
# Which files zsherlock checks as zsh: the function is_zsh, for the GitHub Action and for the
# pre-commit hook.
#
# The pre-commit hook (.pre-commit-hooks.yaml) runs this file as
#
#     zsh-files.sh [OPTION...] [--] FILE...
#
# and it runs zsherlock with the OPTIONs on those FILEs that zsherlock checks as zsh, or on all
# of them when an OPTION names the shell (-s or --shell). pre-commit puts a hook's args before
# the file names: the OPTIONs are the arguments before `--` or before the first one that does
# not start with -, each with its value where it takes one (-S warning or --severity=warning).
# An argument that names a file is a file, even when it starts with -.
#
# The GitHub Action's check.sh sets zf_library and sources this file, for is_zsh alone.
#
# Plain POSIX sh, so that the hook runs with any sh: on Windows, with Git's. All its variables
# start with zf_.

zf_cr=$(printf '\r')
zf_tab=$(printf '\t')
zf_bom=$(printf '\357\273\277')

# Whether zsherlock checks the file as zsh, decided the way zsherlock decides when no -s option,
# `shellcheck shell=` directive or .shellcheckrc names the shell (src/ShellCheck/Parser.hs and
# Data.hs): by the shell that the #! line names; else by the file's name; else by a first line
# of #compdef or #autoload.
is_zsh() {
    zf_file=$1
    zf_first=
    { IFS= read -r zf_first < "$zf_file"; } 2> /dev/null
    zf_first=${zf_first#"$zf_bom"}
    zf_first=${zf_first%"$zf_cr"}
    case $zf_first in
        '#!'*)
            # The words of the #! line, split at spaces and tabs, without globbing.
            zf_ifs=$IFS
            IFS=" $zf_tab"
            # shellcheck disable=SC2086
            case $- in
                *f*) set -- ${zf_first#??} ;;
                *) set -f; set -- ${zf_first#??}; set +f ;;
            esac
            IFS=$zf_ifs
            zf_shell=${1-}
            zf_shell=${zf_shell##*/}
            if [ "$zf_shell" = env ]; then
                # What env runs: the first word after its options and its NAME=value settings.
                shift
                case ${1-} in
                    -S?*) zf_word=${1#-S}; shift; set -- "$zf_word" "$@" ;;
                    --split-string=?*) zf_word=${1#--split-string=}; shift; set -- "$zf_word" "$@" ;;
                esac
                while [ "$#" -gt 0 ]; do
                    case $1 in
                        -*) shift ;;
                        *) break ;;
                    esac
                done
                while [ "$#" -gt 0 ]; do
                    case $1 in
                        *=*) shift ;;
                        *) break ;;
                    esac
                done
                zf_shell=${1-}
            elif [ "$zf_shell" = busybox ] && [ "$#" -gt 1 ]; then
                zf_shell=${2##*/}
                case $zf_shell in
                    sh | ash) zf_shell="busybox $zf_shell" ;;
                esac
            fi
            case $zf_shell in
                zsh | zsh-?*) return 0 ;;
                # zshdb or zshell is not zsh, and zsherlock does not check such a file at all.
                zsh*[!0-9.]*) return 1 ;;
                # zsh5 or zsh5.9
                zsh?*) return 0 ;;
                sh | bash | bats | busybox | 'busybox sh' | 'busybox ash' | dash | ash | ksh | ksh88 | ksh93 | oksh) return 1 ;;
                # A shell such as bash5 that zsherlock knows only by the start of its name: by
                # the file's name, as other unknown programs are.
                sh* | ash* | dash* | 'busybox sh'* | bash* | bats* | ksh* | oksh*) ;;
                # Not a shell, and zsherlock does not check the file.
                awk* | csh* | expect* | fish* | perl* | python* | ruby* | tcsh*) return 1 ;;
            esac
            ;;
    esac
    case $zf_file in
        *.zsh | *.zsh-theme | *.zshenv | *.zprofile | *.zshrc | *.zlogin | *.zlogout) return 0 ;;
        *.ksh | *.bash | *.bats | *.dash | *.envrc) return 1 ;;
    esac
    case ${zf_file##*/} in
        zshenv | zprofile | zshrc | zlogin | zlogout) return 0 ;;
    esac
    case $zf_first in
        '#compdef' | '#compdef'[" $zf_tab"]* | '#autoload' | '#autoload'[" $zf_tab"]*) return 0 ;;
    esac
    return 1
}

# The hook. The options, a `--` and the chosen files are moved, in their order, to the end of
# the arguments, which then hold nothing else.
zf_run() {
    zf_state=option
    zf_forced=
    zf_count=0
    for zf_arg do
        shift
        case $zf_state in
            value)
                set -- "$@" "$zf_arg"
                zf_state=option
                continue
                ;;
            option)
                case $zf_arg in
                    --)
                        set -- "$@" --
                        zf_state=files
                        continue
                        ;;
                    -?*)
                        if ! [ -e "$zf_arg" ]; then
                            set -- "$@" "$zf_arg"
                            case $zf_arg in
                                -s | --shell) zf_forced=yes zf_state=value ;;
                                -s?* | --shell=*) zf_forced=yes ;;
                                -e | -f | -i | -o | -P | -S | -W) zf_state=value ;;
                                --enable | --exclude | --extended-analysis | --files-from | --format) zf_state=value ;;
                                --include | --rcfile | --severity | --source-path | --wiki-link-count) zf_state=value ;;
                            esac
                            continue
                        fi
                        ;;
                esac
                set -- "$@" --
                zf_state=files
                ;;
        esac
        if [ -n "$zf_forced" ] || is_zsh "$zf_arg"; then
            set -- "$@" "$zf_arg"
            zf_count=$((zf_count + 1))
        fi
    done
    [ "$zf_count" -gt 0 ] || exit 0
    if ! command -v zsherlock > /dev/null 2>&1; then
        echo "zsherlock is not on PATH: https://github.com/barbarkaragul-oss/zsherlock#install" >&2
        exit 1
    fi
    exec zsherlock "$@"
}

[ -n "${zf_library-}" ] || zf_run "$@"
