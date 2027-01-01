#!/usr/bin/env bash
#
# Runs the pipeline agent's end-to-end tests (integration/pipelineagent_linux_test.go) against the real
# tools: builds hkdfguard-pipeline and a test build of hkdfguard from a checkout of
# hkdfguard-native-linux, then has cryptoprovider/pipelineagent drive the one and the other decrypt what
# it made. Linux only. Needs Go, a C compiler and the Rust toolchain the checkout's rust-toolchain.toml pins.
#
# scripts/check.sh reports these tests as skipped, having no tools to run. Here a skipped test is a failure.
#
# Usage:
#   scripts/check-pipeline-agent.sh [NATIVE_CHECKOUT]     # default: ../hkdfguard-native-linux
#
# Environment:
#   HKDFGUARD_TEST_TMPDIR  where the tests make their folders: one that only this user or root can
#                          change, all the way up, and so not beneath /tmp. Default: the user's cache folder.

set -euo pipefail

die() { echo "error: $*" >&2; exit 1; }

[[ $# -le 1 ]] || die "usage: scripts/check-pipeline-agent.sh [NATIVE_CHECKOUT]"
[[ "$(uname -s)" == Linux ]] || die "hkdfguard-pipeline runs on Linux only"

repository="$(cd "$(dirname "$0")/.." && pwd)"
native="${1:-${repository}/../hkdfguard-native-linux}"
[[ -f "${native}/pipeline/Cargo.toml" ]] || die "${native} is not a checkout of hkdfguard-native-linux with the pipeline package"
native="$(cd "${native}" && pwd)"

echo "==> building the native tools from ${native}"
(
    # From the checkout, so that rustup reads its rust-toolchain.toml. In the target folders its own
    # scripts/pipeline-e2e.sh uses. Each package alone: built together, they would share features.
    cd "${native}"
    RUSTFLAGS="--cfg hkdfguard_test_paths" CARGO_TARGET_DIR=target/test-paths cargo build --locked -p hkdfguard --bin hkdfguard
    CARGO_TARGET_DIR=target/pipeline cargo build --locked -p hkdfguard-pipeline
)
export HKDFGUARD_TEST_PIPELINE_TOOL="${native}/target/pipeline/debug/hkdfguard-pipeline"
export HKDFGUARD_TEST_PIPELINE_HOST_TOOL="${native}/target/test-paths/debug/hkdfguard"

if [[ -n ${HKDFGUARD_TEST_TMPDIR:-} ]]; then
    # The tests use the user's cache folder; Go's own build cache stays where it is.
    GOCACHE="$(go env GOCACHE)"
    export GOCACHE XDG_CACHE_HOME="${HKDFGUARD_TEST_TMPDIR}"
fi

echo "==> testing"
cd "${repository}/integration"
output="$(mktemp)"
trap 'rm -f "${output}"' EXIT
CGO_ENABLED=1 go test -race -count=1 -v -run '^TestAPipelineAgent_' . | tee "${output}"
! grep -q -e '--- SKIP' "${output}" || die "a pipeline agent test was skipped"
grep -q '^--- PASS: TestAPipelineAgent_' "${output}" || die "no pipeline agent test ran"

echo "==> the pipeline agent works with these tools"
