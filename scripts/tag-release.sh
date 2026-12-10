#!/usr/bin/env bash
#
# Releases every module of this repository at VERSION (set below). Run it with no arguments, from
# any branch, as often as needed: each run works out from GitHub's develop and main what is left
# to do, does the next step, and says what comes after it.
#
#   1. main's go.mod files still require this repository's own modules at another version.
#      A module's go.mod must require its siblings at the version being released: Go ignores
#      replace directives in a dependency, so a consumer resolves those requirements from tags.
#      So: on a new branch off develop, release/VERSION-requires, point every such requirement
#      at VERSION, check each module is still tidy and builds, commit and push the branch. You
#      open its PR into develop and merge develop into main, then run this again.
#      (If develop already has the change and only main lacks it, it just says to merge.)
#   2. main requires VERSION throughout. It switches to main and fast-forwards it to
#      origin/main, checks each module can be released (scripts/release-tag.sh), and tags every
#      one on that commit that isn't tagged yet. Then, once you answer y, it pushes each tag that
#      GitHub doesn't have yet, one per push: GitHub starts no workflow for the tags of a push
#      that carries more than three, and each tag must start its own release.yml run.
#   3. Everything is tagged and pushed: it says so and changes nothing.
#
# Usage: scripts/tag-release.sh

# Run by bash, however it was started: zsh doesn't split words the way this relies on, and sh
# (bash in POSIX mode) can't read process substitution. Before anything else, so nothing below is
# read by the wrong shell.
if [ -z "${BASH_VERSION:-}" ] || case ":${SHELLOPTS:-}:" in *:posix:*) true ;; *) false ;; esac; then
    exec /usr/bin/env bash "$0" "$@"
fi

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

REQUIRES_BRANCH="release/${VERSION}-requires"

cd "$(dirname "$0")/.."

# Go is needed by scripts/release-tag.sh and the module checks; its installer puts it here without
# always adding it to PATH.
if ! command -v go >/dev/null && [[ -x /usr/local/go/bin/go ]]; then
    PATH="${PATH}:/usr/local/go/bin"
fi

die() { echo "error: $*" >&2; exit 1; }

[[ ${VERSION} =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "VERSION '${VERSION}' is not vMAJOR.MINOR.PATCH[-suffix]"

# tag_for prints the release tag of a module directory.
tag_for() {
    if [[ $1 == . ]]; then echo "${VERSION}"; else echo "$1/${VERSION}"; fi
}

# stale_requires prints every requirement, in any go.mod at the given ref (a commit, or "" for the
# working tree), on one of this repository's modules at a version other than VERSION.
stale_requires() {
    git grep -nE 'github\.com/runsecure/hkdfguard-go(/[a-z0-9/]+)? v[0-9]' ${1:+"$1"} -- '*go.mod' |
        grep -v -F " ${VERSION}" || true
}

require_clean_tree() {
    [[ -z $(git status --porcelain) ]] || die "the working tree has changes (untracked files included); commit or stash them first"
}

# remote_tag_commit prints the commit a tag on origin points at, or nothing if origin hasn't it.
remote_tag_commit() {
    local peeled plain
    peeled="$(git ls-remote origin "refs/tags/$1^{}" | cut -f1)"
    plain="$(git ls-remote origin "refs/tags/$1" | cut -f1)"
    echo "${peeled:-${plain}}"
}

# checkout_main switches to main and fast-forwards it to origin/main, so tags only ever land on the
# commit GitHub has. It refuses a local main that has diverged.
checkout_main() {
    if [[ $(git branch --show-current) != main ]]; then
        echo "switching to main"
        git switch -q main || die "could not switch to main"
    fi
    git merge -q --ff-only origin/main || die "local main has commits origin/main doesn't; reconcile it with origin/main first"
    [[ $(git rev-parse HEAD) == $(git rev-parse origin/main) ]] || die "main is not at origin/main"
}

# prepare_requires is step 1: the requirement change, on its own branch off develop.
prepare_requires() {
    echo "main's go.mod files don't all require ${VERSION} yet."
    if [[ -z $(stale_requires origin/develop) ]]; then
        echo "develop already has that change: merge develop into main, then run this again."
        exit 0
    fi
    if git ls-remote --exit-code -q --heads origin "${REQUIRES_BRANCH}" >/dev/null; then
        echo "${REQUIRES_BRANCH} is already on GitHub: merge its PR into develop, merge develop into main, then run this again."
        exit 0
    fi
    git rev-parse -q --verify "refs/heads/${REQUIRES_BRANCH}" >/dev/null &&
        die "a local branch ${REQUIRES_BRANCH} already exists but isn't on GitHub; push it, or delete it (git branch -D ${REQUIRES_BRANCH}) and run this again"

    command -v go >/dev/null || die "go is not on PATH, and not in /usr/local/go/bin"
    echo "Creating ${REQUIRES_BRANCH} from origin/develop."
    git switch -q -c "${REQUIRES_BRANCH}" origin/develop
    git ls-files '*go.mod' | while read -r gomod; do
        # -i.bak and then removing the backup works with both BSD (macOS) and GNU sed.
        sed -i.bak -E "s#(github\.com/runsecure/hkdfguard-go(/[a-z0-9/]+)?) v[0-9][^ ]*#\1 ${VERSION}#" "${gomod}"
        rm -f "${gomod}.bak"
    done
    [[ -z $(stale_requires) ]] || die "some requirements were not updated (left uncommitted on ${REQUIRES_BRANCH}):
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
    [[ ${failed} == 0 ]] || die "fix the modules above; the change is left uncommitted on ${REQUIRES_BRANCH}"

    git commit -q -am "Require this repository's modules at ${VERSION} for release"
    git push -q -u origin "${REQUIRES_BRANCH}"
    echo
    echo "Pushed ${REQUIRES_BRANCH}: every go.mod now requires ${VERSION}. Next: open its PR into develop,"
    echo "merge develop into main once CI passes, then run scripts/tag-release.sh again to tag and push."
}

# tag_and_push is step 2: tag main's commit, then push the tags GitHub doesn't have.
tag_and_push() {
    checkout_main
    command -v go >/dev/null || die "go is not on PATH, and not in /usr/local/go/bin"
    local head dir tag remote
    local -a to_create=() to_push=()
    head="$(git rev-parse HEAD)"
    echo "on main at $(git log -1 --format='%h %s')"

    for dir in "${MODULES[@]}"; do
        tag="$(tag_for "${dir}")"
        remote="$(remote_tag_commit "${tag}")"
        [[ -z ${remote} || ${remote} == "${head}" ]] || die "tag ${tag} is already on GitHub at another commit (${remote:0:7}); release a new version rather than moving it"
        if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
            [[ $(git rev-parse "${tag}^{commit}") == "${head}" ]] || die "local tag ${tag} is not on main's HEAD; delete it (git tag -d ${tag}) and run this again"
        else
            to_create+=("${tag}")
        fi
        [[ -n ${remote} ]] || to_push+=("${tag}")
    done

    # Each array is expanded only when it has entries: bash before 4.4 (macOS's is 3.2) calls an
    # empty one unbound under set -u.
    if [[ ${#to_create[@]} -gt 0 ]]; then
        # Check every module before creating any tag, so a failure leaves none behind.
        for tag in "${to_create[@]}"; do
            scripts/release-tag.sh "${tag}" >/dev/null || die "${tag} can't be released (scripts/release-tag.sh, above)"
        done
        for tag in "${to_create[@]}"; do
            git tag "${tag}"
        done
        echo "tagged ${#to_create[@]} modules at ${VERSION}"
    fi

    if [[ ${#to_push[@]} -eq 0 ]]; then
        echo "All ${#MODULES[@]} modules are tagged ${VERSION} on GitHub; nothing to do."
        return
    fi

    local answer=""
    echo
    echo "Ready to push ${#to_push[@]} tags for ${VERSION}, on $(git log -1 --format='%h %s')."
    echo "Each starts a release, and a published version can't be taken back."
    read -r -p "Push them now? [y/N] " answer || true
    if [[ ${answer} != [yY] && ${answer} != [yY][eE][sS] ]]; then
        echo "Not pushed. The tags are created here; run this again to push them."
        return
    fi
    for tag in "${to_push[@]}"; do
        git push -q origin "refs/tags/${tag}"
        echo "pushed ${tag}"
    done
    echo
    echo "All ${#MODULES[@]} tags are on GitHub; each starts its own release.yml run."
}

# In braces, with the exit inside, so bash has read all of this before running it: switching
# branches can replace this file on disk, and bash would otherwise go on reading whatever is there.
{
    [[ $# == 0 ]] || die "takes no arguments: it releases ${VERSION} (edit VERSION at the top of scripts/tag-release.sh to change it)"
    require_clean_tree
    git fetch -q origin main develop
    if [[ -n $(stale_requires origin/main) ]]; then
        prepare_requires
    else
        tag_and_push
    fi
    exit
}
