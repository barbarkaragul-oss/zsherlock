#!/usr/bin/env bash
# The GitHub Action's second step: run zsherlock on the files it is given, or else on every
# file under the path that git tracks and that zsherlock checks as zsh, and turn its warnings
# into annotations. The step fails as zsherlock does: when it reports anything at or above the
# severity it is asked for (-S), or cannot read a file. Written for bash 3.2 as well (macOS).
set -uo pipefail

annotate=$GITHUB_ACTION_PATH/action/annotate.awk
list=$RUNNER_TEMP/zsherlock-files.txt
out=$RUNNER_TEMP/zsherlock-output.txt
: > "$list"

# Whether zsherlock checks the file as zsh, decided the way zsherlock decides when no -s option,
# `shellcheck shell=` directive or .shellcheckrc names the shell (src/ShellCheck/Parser.hs and
# Data.hs): by the shell that the #! line names; else by the file's name; else by a first line of
# #compdef or #autoload.
is_zsh() {
    local file=$1 first='' shell='' i n
    local -a words
    IFS= read -r first < "$file" 2> /dev/null || [ -n "$first" ] || first=
    first=${first#$'\xEF\xBB\xBF'}
    first=${first%$'\r'}
    if [ "${first#'#!'}" != "$first" ]; then
        read -r -a words <<< "${first#'#!'}"
        n=${#words[@]}
        shell=${words[0]-}
        shell=${shell##*/}
        if [ "$shell" = env ]; then
            # What env runs: the first word after its options and its NAME=value settings.
            case ${words[1]-} in
                -S?*) words[1]=${words[1]#-S} ;;
                --split-string=?*) words[1]=${words[1]#--split-string=} ;;
            esac
            i=1
            while [ "$i" -lt "$n" ] && [ "${words[$i]#-}" != "${words[$i]}" ]; do i=$((i + 1)); done
            while [ "$i" -lt "$n" ] && [ "${words[$i]#*=}" != "${words[$i]}" ]; do i=$((i + 1)); done
            shell=${words[$i]-}
        elif [ "$shell" = busybox ] && [ "$n" -gt 1 ]; then
            shell=${words[1]##*/}
            case $shell in
                sh | ash) shell="busybox $shell" ;;
            esac
        fi
        case $shell in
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
    case $file in
        *.zsh | *.zsh-theme | *.zshenv | *.zprofile | *.zshrc | *.zlogin | *.zlogout) return 0 ;;
        *.ksh | *.bash | *.bats | *.dash | *.envrc) return 1 ;;
    esac
    case ${file##*/} in
        zshenv | zprofile | zshrc | zlogin | zlogout) return 0 ;;
    esac
    case $first in
        '#compdef' | '#compdef'[[:blank:]]* | '#autoload' | '#autoload'[[:blank:]]*) return 0 ;;
    esac
    return 1
}

count=0
if [ -n "${INPUT_FILES:-}" ]; then
    while IFS= read -r file || [ -n "$file" ]; do
        file=${file%$'\r'}
        [ -n "$file" ] || continue
        printf '%s\n' "$file" >> "$list"
        count=$((count + 1))
    done <<< "$INPUT_FILES"
else
    path=${INPUT_PATH:-.}
    while [ "$path" != / ] && [ "${path%/}" != "$path" ]; do path=${path%/}; done
    case $path in
        -*) path=./$path ;;
    esac
    if ! [ -e "$path" ]; then
        echo "::error title=zsherlock::The path to look for zsh files in does not exist."
        exit 1
    fi
    # In a git work tree, the files that git tracks under the path; elsewhere all of them.
    if [ -d "$path" ]; then
        dir=$path name=.
    else
        dir=$(dirname "$path") name=$(basename "$path")
    fi
    all=$RUNNER_TEMP/zsherlock-all.txt
    if [ "$(git -C "$dir" rev-parse --is-inside-work-tree 2> /dev/null)" = true ]; then
        git -C "$dir" ls-files -z -- "$name" > "$all" ||
            { echo "::error title=zsherlock::git could not list the files under the path."; exit 1; }
        prefix=$dir/
    else
        find "$path" -name .git -prune -o -type f -print0 > "$all" ||
            { echo "::error title=zsherlock::Could not list the files under the path."; exit 1; }
        prefix=
    fi
    while IFS= read -r -d '' file; do
        file=$prefix$file
        file=${file#./}
        case $file in
            *$'\n'*) continue ;;
        esac
        if [ -L "$file" ] || ! [ -f "$file" ] || ! is_zsh "$file"; then
            continue
        fi
        printf '%s\n' "$file" >> "$list"
        count=$((count + 1))
    done < "$all"
fi
echo "files-checked=$count" >> "$GITHUB_OUTPUT"

if [ "$count" = 0 ]; then
    echo "::notice title=zsherlock::No zsh files to check."
    exit 0
fi
if [ "$count" = 1 ]; then
    echo "Checking 1 file with $(zsherlock --version | head -n 1)"
else
    echo "Checking $count files with $(zsherlock --version | head -n 1)"
fi

# The options are split at spaces and line breaks, without a shell's expansions. The output
# format comes before them: zsherlock takes the first one it is given, so they cannot change it.
IFS=$' \t\n' read -r -d '' -a extra <<< "${INPUT_ARGS:-}" || true
zsherlock --format=gcc ${extra[@]+"${extra[@]}"} --files-from="$list" > "$out"
status=$?
# Show the output as it is, but with workflow commands off, so that nothing in it can be read
# as one.
token=zsherlock-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
echo "::stop-commands::$token"
cat "$out"
echo "::$token::"
awk -f "$annotate" "$out"
exit "$status"
