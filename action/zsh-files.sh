#!/usr/bin/env sh
# Which files zsherlock checks as zsh (is_zsh), for the GitHub Action and the pre-commit hook,
# and the hook itself.
#
# The pre-commit hook (.pre-commit-hooks.yaml) runs this file as
#
#     zsh-files.sh [OPTION...] -- FILE...
#
# pre-commit puts the hook's args before the file names. The hook's own args are `--`, and args
# that a configuration gives in their place must end with `--` too. The hook runs zsherlock with
# the OPTIONs, `--` and those FILEs that zsherlock checks as zsh, or all of them when an OPTION
# names the shell (-s or --shell). It stops with a message when the `--` is missing, or when an
# argument before it is no option of zsherlock's, names files to check (--files-from) or only
# prints something (--version, --help, --list-optional).
#
# The GitHub Action's check.sh sets zf_library and sources this file, for is_zsh and zf_option.
#
# Plain POSIX sh, so that the hook runs with any sh: on Windows, with Git's. The names of its
# variables, and of its functions but is_zsh, start with zf_.

zf_cr=$(printf '\r')
zf_tab=$(printf '\t')
zf_bom=$(printf '\357\273\277')

# zf_t: $1 without the spaces and tabs at its start.
zf_trim() {
    zf_t=$1
    while :; do
        case $zf_t in
            [" $zf_tab"]*) zf_t=${zf_t#?} ;;
            *) return 0 ;;
        esac
    done
}

# Whether the line $1 is a #! line to zsherlock (readShebang in src/ShellCheck/Parser.hs): one
# that starts with #! or !#, with spaces and then #!, or with `# !` or `!` and then a path, as
# in `! /bin/zsh`. If it is, zf_sb is the rest of the line, up to a carriage return.
zf_shebang() {
    case $1 in
        '#!'* | '!#'*)
            zf_x=${1#??}
            ;;
        '!'*)
            zf_x=${1#?}
            zf_trim "$zf_x"
            case $zf_t in /*) ;; *) return 1 ;; esac
            ;;
        *)
            zf_trim "$1"
            case $zf_t in '#'*) ;; *) return 1 ;; esac
            zf_x=${zf_t#?}
            zf_trim "$zf_x"
            case $zf_t in '!'*) ;; *) return 1 ;; esac
            zf_spaced=
            [ "$zf_t" = "$zf_x" ] || zf_spaced=yes
            zf_x=${zf_t#?}
            if [ -n "$zf_spaced" ]; then
                # Spaces between the # and the !: only with a path after it.
                zf_trim "$zf_x"
                case $zf_t in /*) ;; *) return 1 ;; esac
            fi
            ;;
    esac
    zf_sb=${zf_x%%"$zf_cr"*}
}

# Whether zsherlock checks the file as zsh, decided as zsherlock decides when no -s option,
# `shellcheck shell=` directive or .shellcheckrc names the shell (Parser.hs, ASTLib.hs and
# Data.hs in src/ShellCheck): by the shell that its #! line names, which may come after blank
# lines and comments; else by its name; else by a first line of #compdef or #autoload. Where
# zsherlock takes Unicode spaces for spaces, this does not.
is_zsh() {
    zf_file=$1
    zf_first=
    zf_sb=
    if [ -f "$zf_file" ] && [ -r "$zf_file" ]; then
        zf_n=0
        {
            while IFS= read -r zf_line || [ -n "$zf_line" ]; do
                zf_n=$((zf_n + 1))
                zf_line=${zf_line%"$zf_cr"}
                if [ "$zf_n" = 1 ]; then
                    # zsherlock reads one byte order mark before the #! line.
                    zf_line=${zf_line#"$zf_bom"}
                    zf_first=$zf_line
                fi
                zf_shebang "$zf_line" && break
                # Not a #! line: a blank line or a comment lets the next line be one.
                zf_trim "$zf_line"
                case $zf_t in
                    *"$zf_cr"*) break ;;
                    '' | '#'*) ;;
                    *) break ;;
                esac
            done < "$zf_file"
        } 2> /dev/null || :
    fi
    if [ -n "$zf_sb" ]; then
        # The words of the #! line, split at spaces and tabs, without globbing.
        zf_ifs_set=${IFS+x}
        zf_ifs=${IFS-}
        IFS=" $zf_tab"
        # shellcheck disable=SC2086
        case $- in
            *f*) set -- $zf_sb ;;
            *) set -f; set -- $zf_sb; set +f ;;
        esac
        if [ -n "$zf_ifs_set" ]; then IFS=$zf_ifs; else unset IFS; fi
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
            # A shell such as bash5 that zsherlock knows only by the start of its name: by the
            # file's name, as other unknown programs are.
            sh* | ash* | dash* | 'busybox sh'* | bash* | bats* | ksh* | oksh*) ;;
            # Not a shell, and zsherlock does not check the file.
            awk* | csh* | expect* | fish* | perl* | python* | ruby* | tcsh*) return 1 ;;
        esac
    fi
    case $zf_file in
        *.zsh | *.zsh-theme | *.zshenv | *.zprofile | *.zshrc | *.zlogin | *.zlogout) return 0 ;;
        *.ksh | *.bash | *.bats | *.dash | *.envrc) return 1 ;;
    esac
    case ${zf_file##*/} in
        zshenv | zprofile | zshrc | zlogin | zlogout) return 0 ;;
    esac
    # The first line, after any byte order marks.
    while :; do
        case $zf_first in
            "$zf_bom"*) zf_first=${zf_first#"$zf_bom"} ;;
            *) break ;;
        esac
    done
    case $zf_first in
        '#compdef' | '#compdef'[" $zf_tab$zf_cr"]* | '#autoload' | '#autoload'[" $zf_tab$zf_cr"]*) return 0 ;;
    esac
    return 1
}

# Arguments that the hook cannot take: stop with a message. The GitHub Action has its own.
zf_bad_args() {
    echo "zsherlock hook: the args must be zsherlock's options, each with its value, and then --, as in args: [-S, warning, --]" >&2
    exit 1
}

# One of the hook's or the Action's options. zf_forced: it names the shell. zf_value: its value
# is the next argument. Long options may be shortened, as zsherlock allows, and short ones run
# together, as in -ax. Options that name files to check or only print something, and anything
# that is no option, go to zf_bad_args.
zf_option() {
    case $1 in
        --?*)
            zf_prefix=${1%%=*}
            zf_long=
            for zf_name in --check-sourced --color --enable --exclude --extended-analysis \
                --external-sources --files-from --format --help --include --list-optional \
                --norc --rcfile --severity --shell --source-path --version --wiki-link-count
            do
                case $zf_name in
                    "$zf_prefix"*)
                        [ -z "$zf_long" ] || zf_bad_args
                        zf_long=$zf_name
                        ;;
                esac
            done
            case $zf_long in
                --shell) zf_forced=yes ;;
                --enable | --exclude | --extended-analysis | --format | --include | --rcfile | \
                --severity | --source-path | --wiki-link-count) ;;
                --color) return 0 ;;
                --check-sourced | --external-sources | --norc)
                    [ "$1" = "$zf_prefix" ] || zf_bad_args
                    return 0
                    ;;
                *) zf_bad_args ;;
            esac
            if [ "$1" = "$zf_prefix" ]; then zf_value=yes; fi
            ;;
        -?*)
            zf_short=${1#-}
            while [ -n "$zf_short" ]; do
                case $zf_short in
                    [ax]*) zf_short=${zf_short#?}; continue ;;
                    # -C takes the rest as its value, if there is any.
                    C*) return 0 ;;
                    s*) zf_forced=yes ;;
                    [efioPSW]*) ;;
                    *) zf_bad_args ;;
                esac
                if [ "${#zf_short}" -eq 1 ]; then zf_value=yes; fi
                return 0
            done
            ;;
        *) zf_bad_args ;;
    esac
    return 0
}

# The hook. Each argument is moved, in its order, to the end of the list, or dropped, so that
# the list ends up with the options, `--` and the files for zsherlock.
zf_run() {
    zf_state=options
    zf_value=
    zf_forced=
    zf_count=0
    for zf_arg do
        shift
        if [ "$zf_state" = options ]; then
            if [ "$zf_arg" = -- ]; then
                # `--` as an option's value would be a mistake: it ends the options here.
                [ -z "$zf_value" ] || zf_bad_args
                zf_state=files
            elif [ -n "$zf_value" ]; then
                zf_value=
            else
                zf_option "$zf_arg"
            fi
            set -- "$@" "$zf_arg"
            continue
        fi
        if [ -n "$zf_forced" ] || is_zsh "$zf_arg"; then
            # To zsherlock, a file named - is its standard input, even after --.
            case $zf_arg in -) zf_arg=./- ;; esac
            set -- "$@" "$zf_arg"
            zf_count=$((zf_count + 1))
        fi
    done
    [ "$zf_state" = files ] || zf_bad_args
    [ "$zf_count" -gt 0 ] || exit 0
    if ! command -v zsherlock > /dev/null 2>&1; then
        echo "zsherlock is not on PATH: https://github.com/barbarkaragul-oss/zsherlock#install" >&2
        exit 1
    fi
    exec zsherlock "$@"
}

[ -n "${zf_library-}" ] || zf_run "$@"
