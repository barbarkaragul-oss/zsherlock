#!/usr/bin/env bash
# The GitHub Action's second step: run zsherlock on the files it is given, or else on every
# file under the path that git tracks and that zsherlock checks as zsh, and turn its warnings
# into annotations. The step fails as zsherlock does: when it reports anything at or above the
# severity it is asked for (-S), or cannot read a file. Written for bash 3.2 as well (macOS).
set -euo pipefail

annotate=$GITHUB_ACTION_PATH/action/annotate.awk
work=$(mktemp -d "$RUNNER_TEMP/zsherlock-check.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
list=$work/files
: > "$list"

# is_zsh FILE: whether zsherlock checks the file as zsh; zf_option: the options that args can
# hold. The pre-commit hook runs the same file.
zf_library=yes
# shellcheck source=SCRIPTDIR/zsh-files.sh
. "$GITHUB_ACTION_PATH/action/zsh-files.sh"
zf_bad_args() {
    echo "::error title=zsherlock::args can hold zsherlock's options, each with its value, but no file names and not --files-from, --version, --help or --list-optional."
    exit 1
}

# The options, split at white space without a shell's expansions. The action gives zsherlock
# the files and the output format (zsherlock takes the first format it is given), and the
# options come from args alone, not from SHELLCHECK_OPTS.
IFS=$' \t\r\n' read -r -d '' -a extra <<< "${INPUT_ARGS:-}" || true
zf_value=
for option in ${extra[@]+"${extra[@]}"}; do
    if [ -n "$zf_value" ]; then
        zf_value=
    else
        zf_option "$option"
    fi
done
[ -z "$zf_value" ] || zf_bad_args
unset SHELLCHECK_OPTS

count=0
if [ -n "${INPUT_FILES:-}" ]; then
    while IFS= read -r file || [ -n "$file" ]; do
        file=${file%$'\r'}
        [ -n "$file" ] || continue
        # To zsherlock, a file named - is its standard input.
        case $file in -) file=./- ;; esac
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
    all=$work/candidates
    if [ "$(git -C "$dir" rev-parse --is-inside-work-tree 2> /dev/null)" = true ]; then
        # The path is a name, not a pattern.
        git --literal-pathspecs -C "$dir" ls-files -z -- "$name" > "$all" ||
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
            -) file=./- ;;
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

# zsherlock's output as it is, from both streams, with workflow commands off, so that nothing
# in it, such as a file's name, can be read as one. Then its warnings as annotations.
token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n') || token=
if ! [[ $token =~ ^[0-9a-f]{32}$ ]]; then
    echo "::error title=zsherlock::Could not make a token to turn workflow commands off."
    exit 1
fi
out=$work/stdout
err=$work/stderr
status=0
zsherlock --format=gcc ${extra[@]+"${extra[@]}"} --files-from="$list" > "$out" 2> "$err" || status=$?
echo "::stop-commands::zsherlock-$token"
cat "$out" "$err"
# The line that turns the commands on again must be a line of its own.
echo
echo "::zsherlock-$token::"
awk -f "$annotate" "$out"
exit "$status"
