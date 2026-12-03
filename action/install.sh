#!/usr/bin/env bash
# The GitHub Action's first step: download a zsherlock release for this runner, check it, and
# put the program on the PATH of the job's later steps. Every archive is checked against the
# release's SHA-512 sum; from v0.4.0 on also against its build provenance, with the GitHub CLI.
# The program does not run in this step, which has the job's token. Written for bash 3.2 as
# well (macOS).
set -euo pipefail

repo=barbarkaragul-oss/zsherlock

# The token is for the GitHub CLI alone.
unset gh_token
gh_token=${GH_TOKEN-}
unset GH_TOKEN

fail() {
    printf '::error title=zsherlock::%s\n' "$1"
    exit 1
}

# Shows a file with workflow commands off, so that nothing in it can be read as one.
show() {
    local token
    token=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n') || token=
    [[ $token =~ ^[0-9a-f]{32}$ ]] || fail "Could not make a token to turn workflow commands off."
    echo "::stop-commands::zsherlock-$token"
    cat "$1"
    # The line that turns the commands on again must be a line of its own.
    echo
    echo "::zsherlock-$token::"
}

version=${INPUT_VERSION:-}
if [ -z "$version" ]; then
    # The release that this copy of the action belongs to: its own source names it.
    version=v$(sed -n 's/^zsherlockVersion = "\([0-9][0-9.]*\)"$/\1/p' "$GITHUB_ACTION_PATH/shellcheck.hs")
fi
if ! [[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    fail "The version must be a release tag such as v0.4.0."
fi

case "${RUNNER_OS:-}/${RUNNER_ARCH:-}" in
    Linux/X64) target=linux.x86_64 ;;
    Linux/ARM64) target=linux.aarch64 ;;
    Linux/ARM) target=linux.armv6hf ;;
    macOS/X64) target=darwin.x86_64 ;;
    macOS/ARM64) target=darwin.aarch64 ;;
    # Windows on ARM runs the x86_64 program.
    Windows/X64 | Windows/ARM64) target=windows.x86_64 ;;
    *) fail "zsherlock has no release for ${RUNNER_OS:-this system} on ${RUNNER_ARCH:-this processor}." ;;
esac

if [ "$target" = windows.x86_64 ]; then
    archive=zsherlock-$version.zip
else
    archive=zsherlock-$version.$target.tar.gz
fi
url=https://github.com/$repo/releases/download/$version/$archive
dir=$(mktemp -d "$RUNNER_TEMP/zsherlock.XXXXXXXX")
cd "$dir"

echo "Downloading $url"
fetch() {
    curl --fail --silent --show-error --location --retry 3 \
        --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$1" "$2"
}
fetch "$archive" "$url" || fail "Could not download $archive of zsherlock $version."
fetch "$archive.sha512sum" "$url.sha512sum" || fail "Could not download the SHA-512 sum of $archive."

# The sum file holds one line: the sum, two spaces, and the file name.
want=$(cut -d ' ' -f 1 < "$archive.sha512sum" | tr 'A-F' 'a-f')
if command -v sha512sum > /dev/null; then
    got=$(sha512sum "$archive" | cut -d ' ' -f 1)
else
    got=$(shasum -a 512 "$archive" | cut -d ' ' -f 1)
fi
if [ "${#want}" != 128 ] || [ "$got" != "$want" ]; then
    fail "$archive does not match its SHA-512 sum."
fi
echo "$archive matches its SHA-512 sum."

# Releases before v0.4.0 have no build provenance. The version is compared as text, so that no
# number is too large to compare. Only "false" turns the check off.
if ! [[ $version =~ ^v0+\.0*[0-3]\.[0-9]+$ ]]; then
    if [ "${INPUT_VERIFY_PROVENANCE:-true}" = false ]; then
        echo "Not checking the build provenance: verify-provenance is false."
    else
        command -v gh > /dev/null ||
            fail "The GitHub CLI (gh) is needed to check the build provenance. Install it, or set verify-provenance to false."
        verified=yes
        GH_TOKEN=$gh_token gh attestation verify "$archive" --repo "$repo" \
            --signer-workflow "$repo/.github/workflows/build.yml" \
            --source-ref "refs/tags/$version" --deny-self-hosted-runners \
            --predicate-type https://slsa.dev/provenance/v1 > verify.txt 2>&1 || verified=
        show verify.txt
        [ -n "$verified" ] ||
            fail "$archive has no valid build provenance from $repo's release workflow for $version."
        echo "$archive was built on GitHub's runners by $repo's release workflow from $version."
    fi
fi
unset gh_token

if [ "$target" = windows.x86_64 ]; then
    mkdir bin
    # Git for Windows has unzip; 7-Zip is there as well on GitHub's Windows runners.
    if command -v unzip > /dev/null; then
        unzip -q "$archive" -d bin || fail "Could not unpack $archive."
    else
        7z x -y -obin "$archive" > /dev/null || fail "Could not unpack $archive."
    fi
    bin=$dir/bin
    executable=$bin/zsherlock.exe
else
    tar -xzf "$archive" || fail "Could not unpack $archive."
    bin=$dir/zsherlock-$version
    executable=$bin/zsherlock
fi
if ! [ -f "$executable" ] || ! [ -x "$executable" ]; then
    fail "$archive does not hold the zsherlock program where it should."
fi
echo "zsherlock $version is in $bin."

# GITHUB_PATH takes the folder in the system's own form.
if command -v cygpath > /dev/null; then
    cygpath -w "$bin" >> "$GITHUB_PATH"
else
    printf '%s\n' "$bin" >> "$GITHUB_PATH"
fi
