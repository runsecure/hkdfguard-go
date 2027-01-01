package hashicorpvault_test

import (
	"context"
	"log"

	"github.com/hashicorp/vault/api"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/cryptoprovider/managed"
	"github.com/runsecure/hkdfguard-go/dek"
	"github.com/runsecure/hkdfguard-go/pipeline/hashicorpvault"
	"github.com/runsecure/hkdfguard-go/securefile"
)

// A pipeline pulling three secrets and writing them as files for cache/filepersecret.
func ExampleNew() {
	ctx := context.Background()
	protector, err := managed.NewPipelineDataProtector(dek.NewDefaultFormatProvider(), 3, hkdfguard.DefaultAeadAlgorithm)
	if err != nil {
		log.Fatal(err)
	}
	defer protector.Close()
	config := api.DefaultConfig()  // VAULT_ADDR, VAULT_NAMESPACE, ... from the environment
	config.DisableRedirects = true // or VAULT_DISABLE_REDIRECTS=true; New refuses a client that follows redirects
	// The CA in TLSOptions, VAULT_CLIENT_CERT, ... read, each only from where no untrusted account could
	// write it: administrators, and here the deployers group (gid 1500).
	deployers := securefile.NewKeyFileTrust(securefile.KeyFileTrustOptions{UnixGroupIDs: []uint32{1500}})
	if err := hashicorpvault.ConfigureTLS(ctx, config, hashicorpvault.TLSOptions{FileTrust: deployers}); err != nil {
		log.Fatal(err)
	}
	client, err := api.NewClient(config) // VAULT_TOKEN, or log in with an auth method and SetToken
	if err != nil {
		log.Fatal(err)
	}
	writer, err := hashicorpvault.New(client, protector,
		[]string{"myapp/db#username", "myapp/db#password", "myapp/api"}, hashicorpvault.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer writer.Close()
	if err := writer.PullSecrets(ctx); err != nil {
		log.Fatal(err)
	}
	if err := writer.WriteProtectedSecretFiles(`C:\HkdfGuardSecrets\myapp`); err != nil {
		log.Fatal(err)
	}
	// Then hand protector.KeyBase64() to the wrap tool, and register the key at version 3.
}
