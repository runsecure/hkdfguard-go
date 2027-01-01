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
#      origin/main, checks that CI (ci.yml) has passed on that commit and each module can be
#      released (scripts/release-tag.sh), and tags every one on that commit that isn't tagged yet,
#      with an annotated tag signed by your git signing key, which must be one main's
#      .github/release-signers lists. Then, once you answer y, it pushes each tag that GitHub
#      doesn't have yet, one per push: GitHub starts no workflow for the tags of a push that
#      carries more than three, and each tag must start its own release.yml run.
#
#      These checks come before the push because a pushed tag is already published: the Go module
#      proxy serves a tag's source as soon as anyone asks for it, and release.yml's own checks
#      can only withhold the GitHub Release.
#   3. Everything is tagged and pushed: it says so and changes nothing.
#
# Usage: scripts/tag-release.sh
#
# Looking up CI uses the gh CLI when it is installed and signed in, and otherwise GitHub's API with
# $GITHUB_TOKEN, if set (needed for a private repository).

set -euo pipefail

# The version to release, with the v.
VERSION="v0.9.4"

# Every module release.yml publishes (scripts/release-tag.sh's list); "." is the root module.
MODULES=(
    .
    securefile
    cryptoprovider/managed
    cryptoprovider/pipelineagent
    native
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
)

REQUIRES_BRANCH="release/${VERSION}-requires"

cd "$(dirname "$0")/.."

die() { echo "error: $*" >&2; exit 1; }

# GitHub's main and develop, by their full names: git takes the short origin/main for a tag of that
# name first, if someone pushed one.
readonly ORIGIN_MAIN=refs/remotes/origin/main ORIGIN_DEVELOP=refs/remotes/origin/develop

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

# github_repository prints origin's owner/name, from its URL.
github_repository() {
    local url
    url="$(git remote get-url origin)"
    url="${url%.git}"
    [[ ${url} =~ github\.com[:/]([^/]+/[^/]+)$ ]] || die "origin (${url}) is not a GitHub repository"
    echo "${BASH_REMATCH[1]}"
}

# successful_ci_runs prints how many successful ci.yml runs GitHub has for a commit.
successful_ci_runs() {
    local repository query response
    repository="$(github_repository)"
    query="repos/${repository}/actions/workflows/ci.yml/runs?head_sha=$1&status=success&per_page=1"
    if command -v gh >/dev/null && gh auth status >/dev/null 2>&1; then
        response="$(gh api "${query}")" || die "could not look up CI runs for $1 with gh"
    else
        command -v curl >/dev/null || die "neither gh nor curl is installed, so CI can't be checked"
        local auth=""
        [[ -z ${GITHUB_TOKEN:-} ]] || auth="Authorization: Bearer ${GITHUB_TOKEN}"
        # HTTPS only, redirects included, so the token is never sent in the clear. It goes to curl on its
        # standard input: every account on this machine can read a running command's arguments.
        response="$(curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -H @- -H "Accept: application/vnd.github+json" "https://api.github.com/${query}" <<<"${auth}")" ||
            die "could not look up CI runs for $1 (install and sign in to gh, or set GITHUB_TOKEN for a private repository)"
    fi
    local count
    count="$(printf '%s' "${response}" | sed -n 's/^[[:space:]]*"total_count":[[:space:]]*\([0-9][0-9]*\).*/\1/p; s/^{"total_count":\([0-9][0-9]*\).*/\1/p' | head -1)"
    [[ ${count} =~ ^[0-9]+$ ]] || die "GitHub's answer about CI runs for $1 had no total_count"
    echo "${count}"
}

# require_ci_passed refuses a commit with no successful ci.yml run.
require_ci_passed() {
    local count
    count="$(successful_ci_runs "$1")"
    [[ ${count} -gt 0 ]] || die "CI has not passed on $(git log -1 --format='%h %s' "$1"); wait for ci.yml to succeed on main, then run this again"
    echo "CI has passed on this commit"
}

# release_signers writes main's .github/release-signers to a temporary file and prints its path.
release_signers() {
    local file
    file="$(mktemp)"
    git show "${ORIGIN_MAIN}":.github/release-signers > "${file}" || { rm -f "${file}"; die "origin/main has no .github/release-signers"; }
    echo "${file}"
}

# require_signed_tag refuses a tag that isn't an annotated tag, for itself, signed by a key in the
# signers file $2 - what release.yml checks. git picks the verifier from the signature itself, not from
# gpg.format, so an OpenPGP or X.509 signature by any key this machine's keyring trusts would pass too:
# their programs are replaced with one that always fails, leaving SSH signatures and the signers file.
require_signed_tag() {
    [[ $(git cat-file -t "refs/tags/$1") == tag ]] || die "local tag $1 is not an annotated, signed tag; delete it (git tag -d $1) and run this again"
    [[ $(git cat-file tag "refs/tags/$1" | sed -n '/^$/q; s/^tag //p') == "$1" ]] || die "local tag $1 is a tag object for another tag; delete it (git tag -d $1)"
    git -c gpg.format=ssh -c gpg.program=false -c gpg.openpgp.program=false -c gpg.x509.program=false \
        -c gpg.ssh.allowedSignersFile="$2" verify-tag "$1" >/dev/null 2>&1 ||
        die "tag $1 is not signed by a key main's .github/release-signers lists; delete it (git tag -d $1), set git's user.signingkey to a listed key, and run this again"
}

# checkout_main switches to main and fast-forwards it to origin/main, so tags only ever land on the
# commit GitHub has. It refuses a local main that has diverged.
checkout_main() {
    if [[ $(git branch --show-current) != main ]]; then
        echo "switching to main"
        git switch -q main || die "could not switch to main"
    fi
    git merge -q --ff-only "${ORIGIN_MAIN}" || die "local main has commits origin/main doesn't; reconcile it with origin/main first"
    [[ $(git rev-parse HEAD) == $(git rev-parse "${ORIGIN_MAIN}") ]] || die "main is not at origin/main"
}

# prepare_requires is step 1: the requirement change, on its own branch off develop.
prepare_requires() {
    echo "main's go.mod files don't all require ${VERSION} yet."
    if [[ -z $(stale_requires "${ORIGIN_DEVELOP}") ]]; then
        echo "develop already has that change: merge develop into main, then run this again."
        exit 0
    fi
    if git ls-remote --exit-code -q --heads origin "${REQUIRES_BRANCH}" >/dev/null; then
        echo "${REQUIRES_BRANCH} is already on GitHub: merge its PR into develop, merge develop into main, then run this again."
        exit 0
    fi
    git rev-parse -q --verify "refs/heads/${REQUIRES_BRANCH}" >/dev/null &&
        die "a local branch ${REQUIRES_BRANCH} already exists but isn't on GitHub; push it, or delete it (git branch -D ${REQUIRES_BRANCH}) and run this again"
    command -v go >/dev/null || die "go is not on PATH (export PATH=\"\$PATH:/usr/local/go/bin\")"

    echo "Creating ${REQUIRES_BRANCH} from origin/develop."
    git switch -q -c "${REQUIRES_BRANCH}" "${ORIGIN_DEVELOP}"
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
    local head dir tag remote to_create="" to_push=""
    head="$(git rev-parse HEAD)"
    echo "on main at $(git log -1 --format='%h %s')"

    SIGNERS="$(release_signers)"
    trap 'rm -f "${SIGNERS}"' EXIT

    for dir in "${MODULES[@]}"; do
        tag="$(tag_for "${dir}")"
        remote="$(remote_tag_commit "${tag}")"
        [[ -z ${remote} || ${remote} == "${head}" ]] || die "tag ${tag} is already on GitHub at another commit (${remote:0:7}); release a new version rather than moving it"
        if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
            [[ $(git rev-parse "${tag}^{commit}") == "${head}" ]] || die "local tag ${tag} is not on main's HEAD; delete it (git tag -d ${tag}) and run this again"
            [[ -n ${remote} ]] || require_signed_tag "${tag}" "${SIGNERS}"
        else
            to_create="${to_create} ${tag}"
        fi
        [[ -n ${remote} ]] || to_push="${to_push} ${tag}"
    done

    if [[ -n ${to_push} ]]; then
        require_ci_passed "${head}"
    fi

    if [[ -n ${to_create} ]]; then
        [[ -n $(git config --get user.signingkey) ]] ||
            die "git has no signing key (user.signingkey): release tags must be signed by a key main's .github/release-signers lists"
        # Check every module before creating any tag, so a failure leaves none behind.
        for tag in ${to_create}; do
            scripts/release-tag.sh "${tag}" >/dev/null || die "${tag} can't be released (scripts/release-tag.sh, above)"
        done
        for tag in ${to_create}; do
            git tag -s -m "${tag}" "${tag}" || die "could not create the signed tag ${tag}"
            require_signed_tag "${tag}" "${SIGNERS}"
        done
        echo "tagged $(echo ${to_create} | wc -w | tr -d ' ') modules at ${VERSION}"
    fi

    if [[ -z ${to_push} ]]; then
        echo "All ${#MODULES[@]} modules are tagged ${VERSION} on GitHub; nothing to do."
        return
    fi

    local count answer=""
    count="$(echo ${to_push} | wc -w | tr -d ' ')"
    echo
    echo "Ready to push ${count} tags for ${VERSION}, on $(git log -1 --format='%h %s')."
    echo "Each starts a release, and a published version can't be taken back."
    read -r -p "Push them now? [y/N] " answer || true
    if [[ ${answer} != [yY] && ${answer} != [yY][eE][sS] ]]; then
        echo "Not pushed. The tags are created here; run this again to push them."
        return
    fi
    for tag in ${to_push}; do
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
    if [[ -n $(stale_requires "${ORIGIN_MAIN}") ]]; then
        prepare_requires
    else
        tag_and_push
    fi
    exit
}
