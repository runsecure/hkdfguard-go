// Package integration holds the end-to-end tests that cross module boundaries: the paths a
// deployment and a running application actually take, from a pipeline encrypting configuration and
// delivering its DEK with hkdfguard wrap, to the application reading it back through the native
// library - the Go port of the .NET native integration tests.
//
// It is a module of its own so the published modules never depend on each other: it requires the
// root module, cryptoprovider/managed, cryptoprovider/pipelineagent, pipeline and native through replace
// directives, is never tagged or
// published, and contains only tests. The configurationresolver folder below it is not part of it:
// integration/configurationresolver is a separate, published module, with its own go.mod.
//
// Run them from this directory:
//
//	CGO_ENABLED=1 go test ./...   (cgo on macOS and Linux; Windows needs neither)
//
// Like the native module's own tests, they run against a provisioned test service (see
// HKDFGUARD_TEST_SERVICE and the provisioning scripts under native/scripts) and are reported as
// skipped where there is none. They need the hkdfguard command installed with the library, and a
// folder beneath a key file root of the native policy: on Linux /var/lib/hkdfguard/keys/<user>-tests,
// on Windows %SystemDrive%\HkdfGuardKeys\<user>-tests (both made by the provisioning scripts), and
// on macOS ~/.hkdfguard/go-tests, made on first use.
//
// The pipeline agent's tests, on Linux only, need no provisioned service: they run hkdfguard-pipeline and
// a test build of hkdfguard, named by HKDFGUARD_TEST_PIPELINE_TOOL and HKDFGUARD_TEST_PIPELINE_HOST_TOOL
// (see pipelineagent_linux_test.go), and are reported as skipped where those aren't set.
// scripts/check-pipeline-agent.sh builds both and runs them, as CI does.
package integration
