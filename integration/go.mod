module github.com/runsecure/hkdfguard-go/integration

go 1.27.1

toolchain go1.27.5

require (
	github.com/runsecure/hkdfguard-go v0.9.4
	github.com/runsecure/hkdfguard-go/cryptoprovider/managed v0.9.4
	github.com/runsecure/hkdfguard-go/cryptoprovider/pipelineagent v0.9.4
	github.com/runsecure/hkdfguard-go/native v0.9.4
	github.com/runsecure/hkdfguard-go/pipeline v0.9.4
	golang.org/x/sys v0.51.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/runsecure/hkdfguard-go/cache/filepersecret v0.9.4 // indirect
	github.com/runsecure/hkdfguard-go/securefile v0.9.4 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	golang.org/x/crypto v0.62.0 // indirect
)

replace (
	github.com/runsecure/hkdfguard-go => ../
	github.com/runsecure/hkdfguard-go/cache/filepersecret => ../cache/filepersecret
	github.com/runsecure/hkdfguard-go/cryptoprovider/managed => ../cryptoprovider/managed
	github.com/runsecure/hkdfguard-go/cryptoprovider/pipelineagent => ../cryptoprovider/pipelineagent
	github.com/runsecure/hkdfguard-go/native => ../native
	github.com/runsecure/hkdfguard-go/pipeline => ../pipeline
	github.com/runsecure/hkdfguard-go/securefile => ../securefile
)
