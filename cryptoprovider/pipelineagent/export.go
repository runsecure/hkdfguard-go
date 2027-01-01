package pipelineagent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/internal/printable"
)

// manifestFormat is the one manifest.json format this package reads.
const manifestFormat = "hkdfguard-pipeline-manifest-v1"

// maxManifestLength bounds manifest.json: it lists every value's name and every host.
const maxManifestLength = 64 << 20

// SealOptions are how the DEK is sealed. Give exactly one of SigningKeyFile and SignerPublicKeyFile.
type SealOptions struct {
	// ExpiresIn is how long each host may still accept its envelope: whole seconds, MinLifetime to
	// MaxLifetime. Required. Keep it at or below the hosts' max_envelope_lifetime_seconds, an hour
	// by default.
	ExpiresIn time.Duration

	// SigningKeyFile is the ML-DSA-87 signing key that hkdfguard signer-key create made. The agent
	// opens it itself: the key never reaches this process.
	SigningKeyFile string

	// SignerPublicKeyFile is the public key of a signer outside the pipeline, such as a KMS or HSM.
	// The envelopes are then written unsigned, each with its MessageFile and MuFile: sign either, and
	// complete the envelope with hkdfguard attach-signature before it expires.
	SignerPublicKeyFile string
}

// Release is what ExportSealed made. None of it is secret.
type Release struct {
	// Folder is the full path of the folder it is in, and ManifestFile of its manifest.json.
	Folder, ManifestFile string

	// SignerFingerprint is the signer's, as the hosts pin it: 64 hex digits.
	SignerFingerprint string

	// Signed is false when the envelopes still need the signature of SignerPublicKeyFile's owner.
	Signed bool

	// Hosts are the hosts file's, in its order.
	Hosts []SealedHost
}

// SealedHost is one host's envelope.
type SealedHost struct {
	// Name is the host's name in the hosts file.
	Name string

	// EnvelopeFile is the full path of its envelope, for hkdfguard wrap --dek-envelope-file.
	EnvelopeFile string

	// MessageFile and MuFile are what an outside signer signs, one or the other; "" in a signed
	// release.
	MessageFile, MuFile string

	// DeliveryKeyID is the fingerprint of the delivery key it is sealed to, and EnvelopeID the
	// envelope's own, which the host's audit log records.
	DeliveryKeyID, EnvelopeID string

	// CreatedAt and ExpiresAt bound when the host accepts it.
	CreatedAt, ExpiresAt time.Time
}

// ExportSealed has the agent seal the DEK to every host pinned at Start, and end, wiping it. The tool
// makes the folder, which must not exist, in one that does. Write the encrypted secrets first: every
// later Encrypt or ExportSealed fails with hkdfguard.ErrClosed.
//
// It fails with ErrInvalidArgument for options the tool isn't run with, and with a *ToolError when the
// tool refuses. A refusal, such as a signing key it can't read, leaves the agent running, so the call
// can be made again. Where the tool failed after sealing, writing the envelopes, its message says the
// agent has ended: start again with a new one. Close the agent after any failure.
func (a *Agent) ExportSealed(ctx context.Context, folder string, options SealOptions) (*Release, error) {
	seconds, err := wholeSeconds("ExpiresIn", options.ExpiresIn)
	if err != nil {
		return nil, err
	}
	if folder == "" {
		return nil, invalidArgument("a folder is required")
	}
	if folder, err = filepath.Abs(folder); err != nil {
		return nil, err
	}
	arguments := []string{"--out", folder, "--expires-in", seconds}
	switch {
	case (options.SigningKeyFile == "") == (options.SignerPublicKeyFile == ""):
		return nil, invalidArgument("give exactly one of SigningKeyFile and SignerPublicKeyFile")
	case options.SigningKeyFile != "":
		key, err := filepath.Abs(options.SigningKeyFile)
		if err != nil {
			return nil, err
		}
		arguments = append(arguments, "--sign-key", key)
	default:
		key, err := filepath.Abs(options.SignerPublicKeyFile)
		if err != nil {
			return nil, err
		}
		arguments = append(arguments, "--unsigned", "--signer-public-key", key)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ended {
		return nil, hkdfguard.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := run(ctx, a.tool, "export", nil, append([]string{"--agent", a.socket}, arguments...)...); err != nil {
		return nil, err
	}
	a.ended = true
	return readRelease(folder, options.SigningKeyFile != "")
}

type manifest struct {
	Format            string `json:"format"`
	Mode              string `json:"mode"`
	SignerFingerprint string `json:"signer_fingerprint"`
	Signed            bool   `json:"signed"`
	Hosts             []struct {
		Name          string `json:"name"`
		DeliveryKeyID string `json:"delivery_key_id"`
		EnvelopeID    string `json:"envelope_id"`
		CreatedAt     int64  `json:"created_at"`
		ExpiresAt     int64  `json:"expires_at"`
	} `json:"hosts"`
}

// readRelease reads back what the tool wrote in folder, and checks each envelope it names is there.
func readRelease(folder string, signed bool) (*Release, error) {
	release := &Release{Folder: folder, ManifestFile: filepath.Join(folder, "manifest.json"), Signed: signed}
	file, err := os.Open(release.ManifestFile)
	if err != nil {
		return nil, unreadable(err)
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, maxManifestLength+1))
	if err != nil {
		return nil, unreadable(err)
	}
	if len(text) > maxManifestLength {
		return nil, unreadable(fmt.Errorf("it is over %d bytes", maxManifestLength))
	}
	var m manifest
	if err := json.Unmarshal(text, &m); err != nil {
		return nil, unreadable(err)
	}
	switch {
	case m.Format != manifestFormat:
		return nil, unreadable(fmt.Errorf("its format is '%s', not %s", printable.Limited(m.Format, 100), manifestFormat))
	case m.Mode != "sealed" || m.Signed != signed || len(m.Hosts) == 0:
		return nil, unreadable(fmt.Errorf("it doesn't describe the export asked for"))
	}
	release.SignerFingerprint = m.SignerFingerprint
	for _, h := range m.Hosts {
		// The tool allows a host only a plain name; anything else would lead out of the folder.
		if h.Name == "." || !filepath.IsLocal(h.Name) || filepath.Base(h.Name) != h.Name {
			return nil, unreadable(fmt.Errorf("it names a host '%s'", printable.Limited(h.Name, 100)))
		}
		host := SealedHost{
			Name: h.Name, EnvelopeFile: filepath.Join(folder, "hosts", h.Name, "dek.envelope"),
			DeliveryKeyID: h.DeliveryKeyID, EnvelopeID: h.EnvelopeID,
			CreatedAt: time.Unix(h.CreatedAt, 0).UTC(), ExpiresAt: time.Unix(h.ExpiresAt, 0).UTC(),
		}
		files := []string{host.EnvelopeFile}
		if !signed {
			host.MessageFile = filepath.Join(folder, "hosts", h.Name, "dek.message")
			host.MuFile = filepath.Join(folder, "hosts", h.Name, "dek.mu")
			files = append(files, host.MessageFile, host.MuFile)
		}
		for _, path := range files {
			if info, err := os.Lstat(path); err != nil {
				return nil, unreadable(err)
			} else if !info.Mode().IsRegular() || info.Size() == 0 {
				return nil, unreadable(fmt.Errorf("%s isn't a file with something in it", path))
			}
		}
		release.Hosts = append(release.Hosts, host)
	}
	return release, nil
}

// unreadable is err, met reading a release the tool said it wrote: the agent has ended by then.
func unreadable(err error) error {
	return fmt.Errorf("pipelineagent: the DEK was sealed and the agent has ended, but its release can't be used; start again with a new agent: %w", err)
}
