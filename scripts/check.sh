#!/usr/bin/env bash
#
# Every check CI runs, in one place, so a developer runs exactly what a pull request will:
# formatting, tidy module files, vet, build, the tests under the race detector, and govulncheck,
# for each module - then type-checks the native, securefile and options/certificate modules for
# every platform they support, whatever this host is. Stops at the first failure.
#
# Usage (from the repository root, or anywhere):
#   scripts/check.sh                       # every module
#   scripts/check.sh native integration    # one or more module directories
#
# Environment:
#   CGO_ENABLED            defaults to 1 on macOS and Linux (native and the race detector need it);
#                          left alone on Windows.
#   HKDFGUARD_CHECK_RACE   0 skips the race detector (no C toolchain on this host).
#   HKDFGUARD_TEST_SERVICE a provisioned native service: the native round trips then run too;
#                          HKDFGUARD_TEST_SERVICE_OTHER a second one, for the cross-service checks.
#   HKDFGUARD_TEST_AWS_SECRET_NAME, HKDFGUARD_TEST_AZURE_SECRET_ID,
#   HKDFGUARD_TEST_GOOGLE_SECRET_NAME, HKDFGUARD_TEST_VAULT_SECRET_NAME  a secret in each store:
#                          the secret caches' (cache/awssecretsmanager, cache/azurekeyvault,
#                          cache/googlesecretmanager, cache/hashicorpvault) real-store integration
#                          tests then run too; see each cache's how-to under docs/how-to.
#   HKDFGUARD_TEST_WINDOWS_CERT_STORE  1 on Windows: options/certificate's real-store round trips
#                          then run too, making and removing throwaway certificates in
#                          CurrentUser\My with New-SelfSignedCertificate.
#   HKDFGUARD_TEST_MACOS_KEYCHAIN  1 on macOS: options/certificate's real-keychain round trips then
#                          run too, importing and deleting throwaway identities in the login
#                          keychain.
#   HKDFGUARD_TEST_PIPELINE_TOOL, HKDFGUARD_TEST_PIPELINE_HOST_TOOL  on Linux, hkdfguard-pipeline and
#                          a test build of hkdfguard: integration's pipeline agent tests then run too;
#                          scripts/check-pipeline-agent.sh builds both and runs them.
#
# The native round trips (native, integration) are reported as skipped unless this host has a
# provisioned test service; see native/scripts. The pipeline agent tests are reported as skipped
# unless their tools are named. Each secret cache's real-store round trips are
# reported as skipped unless its secret is named, and options/certificate's real-store and
# real-keychain round trips unless asked for.

set -euo pipefail

cd "$(dirname "$0")/.."

# Pinned, so a CI run is reproducible; the Go module proxy and checksum database verify it.
readonly GOVULNCHECK_VERSION="v1.9.0"

readonly ALL_MODULES=(. securefile cryptoprovider/managed cryptoprovider/pipelineagent native cache/awssecretsmanager cache/azurekeyvault cache/googlesecretmanager cache/hashicorpvault cache/filepersecret cache/jsonsecretsfile pipeline pipeline/awssecretsmanager pipeline/azurekeyvault pipeline/googlesecretmanager pipeline/hashicorpvault integration/configurationresolver options/certificate integration)
modules=("$@")
[[ ${#modules[@]} -gt 0 ]] || modules=("${ALL_MODULES[@]}")

note() { echo; echo "==> $*"; }
die() { echo "error: $*" >&2; exit 1; }

case "$(go env GOOS)" in
    darwin|linux) export CGO_ENABLED="${CGO_ENABLED:-1}" ;;
esac

race=(-race)
[[ ${HKDFGUARD_CHECK_RACE:-1} == 1 ]] || race=()

go version

for module in "${modules[@]}"; do
    [[ -f "${module}/go.mod" ]] || die "${module} is not a module directory"
    (
        cd "${module}"
        name="$(go list -m)"

        note "${name}: formatting"
        unformatted="$(gofmt -l .)"
        [[ -z ${unformatted} ]] || die "not gofmt-formatted:"$'\n'"${unformatted}"

        note "${name}: go.mod and go.sum are tidy"
        go mod tidy -diff

        note "${name}: vet"
        go vet ./...

        note "${name}: build"
        go build ./...

        note "${name}: test"
        go test "${race[@]}" -count=1 ./...

        note "${name}: govulncheck"
        # Built with the toolchain this module resolves to (its toolchain line), not the one
        # govulncheck's own go.mod asks for: "go run pkg@version" otherwise picks a toolchain from
        # govulncheck's minimum, and a govulncheck built with an older Go than the module's can't
        # type-check the module, or that Go's standard library.
        GOTOOLCHAIN="$(go env GOVERSION)" go run "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" ./...
    )
done

note "native: type-checks for every supported platform"
(
    cd native
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
    GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go vet ./...
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./...
    GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go vet ./...
)

note "securefile: type-checks for every supported platform"
(
    cd securefile
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
    GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go vet ./...
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./...
    GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go vet ./...
    GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./...  # unsupported: refused at run time, must still build
)

note "options/certificate: type-checks for every supported platform"
(
    cd options/certificate
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
    GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go vet ./...
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./...
    GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go vet ./...  # the keychain needs cgo: type-checked on macOS itself
    GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go vet ./... # no store: files only, must still build
)

note "all checks passed"
