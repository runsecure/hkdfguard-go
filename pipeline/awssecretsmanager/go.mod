module github.com/runsecure/hkdfguard-go/pipeline/awssecretsmanager

go 1.27.1

toolchain go1.27.5

require (
	github.com/aws/aws-sdk-go-v2 v1.49.1
	github.com/aws/aws-sdk-go-v2/config v1.33.29
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.52.0
	github.com/aws/smithy-go v1.29.0
	github.com/runsecure/hkdfguard-go v0.9.2
	github.com/runsecure/hkdfguard-go/cryptoprovider/managed v0.9.2
	github.com/runsecure/hkdfguard-go/pipeline v0.9.2
)

require (
	github.com/aws/aws-sdk-go-v2/credentials v1.21.10 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.13 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.16 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.16 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.16 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.28 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.16 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.15.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.40.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.45.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.56.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/runsecure/hkdfguard-go/cache/filepersecret v0.9.2 // indirect
	github.com/runsecure/hkdfguard-go/securefile v0.9.2 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace (
	github.com/runsecure/hkdfguard-go => ../..
	github.com/runsecure/hkdfguard-go/cache/filepersecret => ../../cache/filepersecret
	github.com/runsecure/hkdfguard-go/cryptoprovider/managed => ../../cryptoprovider/managed
	github.com/runsecure/hkdfguard-go/pipeline => ..
	github.com/runsecure/hkdfguard-go/securefile => ../../securefile
)
