module github.com/runsecure/hkdfguard-go/pipeline/hashicorpvault

go 1.27.1

toolchain go1.27.5

require (
	github.com/hashicorp/vault/api v1.23.0
	github.com/runsecure/hkdfguard-go v0.9.2
	github.com/runsecure/hkdfguard-go/cryptoprovider/managed v0.9.2
	github.com/runsecure/hkdfguard-go/pipeline v0.9.2
)

require (
	github.com/cenkalti/backoff/v4 v4.3.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/hashicorp/errwrap v1.1.0 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-multierror v1.1.1 // indirect
	github.com/hashicorp/go-retryablehttp v0.7.8 // indirect
	github.com/hashicorp/go-rootcerts v1.1.0 // indirect
	github.com/hashicorp/go-secure-stdlib/parseutil v0.2.0 // indirect
	github.com/hashicorp/go-secure-stdlib/strutil v0.1.2 // indirect
	github.com/hashicorp/go-sockaddr v1.0.7 // indirect
	github.com/hashicorp/hcl v1.0.1-vault-7 // indirect
	github.com/mitchellh/go-homedir v1.1.0 // indirect
	github.com/mitchellh/mapstructure v1.5.0 // indirect
	github.com/runsecure/hkdfguard-go/cache/filepersecret v0.9.2 // indirect
	github.com/runsecure/hkdfguard-go/securefile v0.9.2 // indirect
	github.com/ryanuber/go-glob v1.0.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.16.0 // indirect
)

replace (
	github.com/runsecure/hkdfguard-go => ../..
	github.com/runsecure/hkdfguard-go/cache/filepersecret => ../../cache/filepersecret
	github.com/runsecure/hkdfguard-go/cryptoprovider/managed => ../../cryptoprovider/managed
	github.com/runsecure/hkdfguard-go/pipeline => ..
	github.com/runsecure/hkdfguard-go/securefile => ../../securefile
)
