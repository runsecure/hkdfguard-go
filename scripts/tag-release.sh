#!/usr/bin/env bash
#
# Tags every releasable module of this repository at one version, in three steps:
#
#   scripts/tag-release.sh requires   On a branch off develop: point every go.mod's requirement on
#                                     this repository's own modules at VERSION, and check each
#                                     module is still tidy and builds. Commit, PR and merge to main.
#   scripts/tag-release.sh tag        Once that is merged: switch to main, fast-forward it to
#                                     origin/main, check each module can be released
#                                     (scripts/release-tag.sh) and create its tag there.
#   scripts/tag-release.sh push       Switch to main the same way, and push the tags, one per push:
#                                     GitHub starts no workflow for the tags of a push that carries
#                                     more than three, so each is pushed alone to start its
#                                     release.yml run.
#
# A module's go.mod must require its sibling modules at the version being released: Go ignores
# replace directives in a dependency, so a consumer resolves those requirements from tags.
#
# Usage: scripts/tag-release.sh requires|tag|push

set -euo pipefail

# The version to release, with the v.
VERSION="v0.9.2"

# Every module release.yml publishes (scripts/release-tag.sh's list); "." is the root module.
MODULES=(
    .
    securefile
    cryptoprovider/aesgcm256
    keywrapping/nativev1
    keywrapping/awskms
    keywrapping/azurekeyvault
    keywrapping/googlekms
    keywrapping/hashicorpvault
    cache/awssecretsmanager
    cache/azurekeyvault
    cache/googlesecretmanager
    cache/hashicorpvault
    cache/filepersecret
    cache/jsonsecretsfile
    pipeline
    pipeline/awssecretsmanager
    pipeline/azurekeyvault
    pipeline/googlesecretmanager
    pipeline/hashicorpvault
    integration/configurationresolver
    options/certificate
    systemdcredentials
)

cd "$(dirname "$0")/.."

die() { echo "error: $*" >&2; exit 1; }

[[ ${VERSION} =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "VERSION '${VERSION}' is not vMAJOR.MINOR.PATCH[-suffix]"

# tag_for prints the release tag of a module directory.
tag_for() {
    if [[ $1 == . ]]; then echo "${VERSION}"; else echo "$1/${VERSION}"; fi
}

# stale_requires prints every requirement, in any go.mod, on one of this repository's modules at a
# version other than VERSION.
stale_requires() {
    git ls-files '*go.mod' | while read -r gomod; do
        grep -nE 'github\.com/runsecure/hkdfguard-go(/[a-z0-9/]+)? v[0-9]' "${gomod}" |
            grep -v -F " ${VERSION}" | sed "s#^#${gomod}:#" || true
    done
}

require_clean_tree() {
    [[ -z $(git status --porcelain) ]] || die "the working tree has changes; commit or stash them first"
}

# checkout_main switches to main and fast-forwards it to origin/main, so tags only ever land on the
# commit GitHub has. It refuses with uncommitted changes, or a local main that has diverged.
checkout_main() {
    require_clean_tree
    git fetch -q origin main
    if [[ $(git branch --show-current) != main ]]; then
        echo "switching to main"
        git switch -q main || die "could not switch to main"
    fi
    git merge -q --ff-only origin/main || die "local main has commits origin/main doesn't; reconcile it with origin/main first"
    [[ $(git rev-parse HEAD) == $(git rev-parse origin/main) ]] || die "main is not at origin/main"
    echo "on main at $(git log -1 --format='%h %s')"
}

cmd_requires() {
    require_clean_tree
    [[ $(git branch --show-current) != main ]] || die "run this on a branch off develop, not on main"

    git ls-files '*go.mod' | while read -r gomod; do
        # -i.bak and then removing the backup works with both BSD (macOS) and GNU sed.
        sed -i.bak -E "s#(github\.com/runsecure/hkdfguard-go(/[a-z0-9/]+)?) v[0-9][^ ]*#\1 ${VERSION}#" "${gomod}"
        rm -f "${gomod}.bak"
    done
    [[ -z $(stale_requires) ]] || die "some requirements were not updated:
$(stale_requires)"

    local failed=0 gomod dir
    while read -r gomod; do
        dir="$(dirname "${gomod}")"
        echo "checking ${dir}"
        if ! (cd "${dir}" && go mod tidy -diff && go build ./...); then
            echo "  ${dir} is not tidy or does not build" >&2
            failed=1
        fi
    done < <(git ls-files '*go.mod')
    [[ ${failed} == 0 ]] || die "fix the modules above before committing"

    echo
    git diff --stat
    echo
    echo "Every requirement now names ${VERSION}. Next:"
    echo "  git commit -am \"Require sibling modules at ${VERSION} for release\" && git push -u origin HEAD"
    echo "then merge to develop and main, and run: scripts/tag-release.sh tag (it switches to main itself)"
}

cmd_tag() {
    checkout_main
    [[ -z $(stale_requires) ]] || die "these requirements don't name ${VERSION}; run scripts/tag-release.sh requires on a branch first:
$(stale_requires)"

    local dir tag
    # Check every module before creating any tag, so a failure leaves none behind.
    for dir in "${MODULES[@]}"; do
        tag="$(tag_for "${dir}")"
        if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null || git ls-remote --exit-code -q --tags origin "refs/tags/${tag}" >/dev/null; then
            die "tag ${tag} already exists; release a new version rather than moving it"
        fi
        scripts/release-tag.sh "${tag}" >/dev/null || die "${tag} can't be released (scripts/release-tag.sh, above)"
    done
    for dir in "${MODULES[@]}"; do
        tag="$(tag_for "${dir}")"
        git tag "${tag}"
        echo "tagged ${tag}"
    done

    echo
    echo "${#MODULES[@]} tags created on $(git log -1 --format='%h %s'). Next: scripts/tag-release.sh push"
}

cmd_push() {
    checkout_main

    local dir tag
    for dir in "${MODULES[@]}"; do
        tag="$(tag_for "${dir}")"
        git rev-parse -q --verify "refs/tags/${tag}" >/dev/null || die "tag ${tag} doesn't exist; run scripts/tag-release.sh tag first"
        [[ $(git rev-parse "${tag}^{commit}") == $(git rev-parse HEAD) ]] || die "tag ${tag} is not on main's HEAD"
    done
    for dir in "${MODULES[@]}"; do
        tag="$(tag_for "${dir}")"
        if git ls-remote --exit-code -q --tags origin "refs/tags/${tag}" >/dev/null; then
            echo "already pushed: ${tag}"
            continue
        fi
        git push origin "refs/tags/${tag}"
    done
    echo
    echo "All ${#MODULES[@]} tags are pushed; each starts its own release.yml run."
}

# In braces, with the exit inside, so bash has read all of this before running it: switching to main
# can replace this file on disk, and bash would otherwise go on reading whatever is there now.
{
    case "${1:-}" in
        requires) cmd_requires ;;
        tag) cmd_tag ;;
        push) cmd_push ;;
        *) die "usage: scripts/tag-release.sh requires|tag|push (releases ${VERSION}; edit VERSION at the top to change it)" ;;
    esac
    exit
}
