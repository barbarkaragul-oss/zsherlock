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

# is_zsh FILE: whether zsherlock checks the file as zsh. The pre-commit hook runs the same file.
zf_library=yes
# shellcheck source=SCRIPTDIR/zsh-files.sh
. "$GITHUB_ACTION_PATH/action/zsh-files.sh"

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
