package dek

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/internal/printable"
)

const (
	// DefaultEphemeralKeyRotation is how often a ring with ephemeral keys adds a fresh one as its
	// current version, unless configured otherwise.
	DefaultEphemeralKeyRotation = 24 * time.Hour

	// MinEphemeralKeyRotation is the shortest rotation interval accepted. A native ephemeral key is
	// generated through the KEK, so rotating faster buys no security and only loads it.
	MinEphemeralKeyRotation = time.Hour

	// DefaultEphemeralKeyRetention is how long a superseded ephemeral key stays registered for
	// decryption, unless configured otherwise.
	DefaultEphemeralKeyRetention = 24 * time.Hour

	// MinEphemeralKeyRetention is the shortest retention accepted.
	MinEphemeralKeyRetention = time.Minute
)

var (
	// ErrInvalidConfig reports a Config that is missing something Build needs, or has a value out
	// of range.
	ErrInvalidConfig = errors.New("dek: invalid key ring configuration")

	// ErrInvalidKeyFile reports a key file the native library refused as not holding a wrapped key.
	// It is hkdfguard.ErrInvalidKeyFile.
	ErrInvalidKeyFile = hkdfguard.ErrInvalidKeyFile
)

// KeyFile registers a key file at a version.
type KeyFile struct {
	// Version is the key ring version the key file's DEK is registered at.
	Version int

	// Path is the key file's path, made absolute by Build (filepath.Abs, on the string alone).
	// On Linux it must lie beneath a key file root of the native policy - by default
	// /etc/hkdfguard/keys or /var/lib/hkdfguard/keys, in a folder per service such as
	// /etc/hkdfguard/keys/com.example.orders/ - or the native library refuses it unopened.
	Path string

	// Algorithm is the one algorithm the key file's DEK is used with: the one its pipeline run
	// delivered with it. Zero takes Config.Algorithm.
	Algorithm hkdfguard.AeadAlgorithm
}

// EphemeralKey registers an ephemeral key - a DEK generated at Build and never written to disk - at
// a version.
type EphemeralKey struct {
	Version int

	// Algorithm is the one algorithm the key is used with; zero takes Config.Algorithm. A rotation
	// keeps the algorithm of the key it replaces.
	Algorithm hkdfguard.AeadAlgorithm
}

// Config describes the KeyRing Build assembles. For each key file, Build asks the
// CryptoProviderFactory to OpenKeyFile it; for each ephemeral version, to CreateEphemeral one (or
// CreateNativeEphemeral, with EphemeralKeysNative). Every provider is wrapped in a Key the ring
// owns. Each key's algorithm is resolved once, at Build, and never changes.
//
// Key files are rotated by deployment: each pipeline run delivers a fresh key file, which is
// registered at a higher version. Ephemeral keys are rotated by the ring itself: one with any
// ephemeral key adds a fresh one as its current version every EphemeralKeyRotation, and early when
// its current key can no longer encrypt. Rotation must never supersede a key file, so while the
// schedule is enabled every key file must be at a version below the highest ephemeral one.
//
// Refresh, fail-open and key age are not set here: the native policy alone governs them, for key
// files and native ephemeral keys alike (its [session] and [payloads] tables).
type Config struct {
	// CryptoProviderFactory creates each key's provider. Required: the native module's factory for
	// key files and native ephemeral keys; cryptoprovider/managed's for managed ephemeral keys
	// alone.
	CryptoProviderFactory hkdfguard.CryptoProviderFactory

	// ServiceName is the service whose KEK protects this ring's key files and native ephemeral
	// keys. Required with any key file, or with native ephemeral keys.
	ServiceName string

	// Algorithm is the ring's default algorithm, for keys that name none; hkdfguard.AES256GCM when
	// zero.
	Algorithm hkdfguard.AeadAlgorithm

	// KeyFiles are the key files to register. Build never reads one: it passes each absolute path
	// to the factory, and only the native library opens it, with its own ownership, permission and
	// key-file-root checks. Register the same key file at one version only.
	KeyFiles []KeyFile

	// EphemeralKeys are versions whose DEK is generated at Build and never written to disk. The
	// highest version across KeyFiles and EphemeralKeys becomes current. At least one key file or
	// ephemeral key is required.
	EphemeralKeys []EphemeralKey

	// EphemeralKeyStorage says where ephemeral keys live: hkdfguard.EphemeralKeysManaged (the
	// default) in this process's memory, or hkdfguard.EphemeralKeysNative inside the native library,
	// which never falls back to managed keys. Native ephemeral keys count against the native
	// policy's [session] max_wrapped_sessions (16 by default) across the whole process: a ring holds
	// about EphemeralKeyRetention / EphemeralKeyRotation + 1 of them.
	EphemeralKeyStorage hkdfguard.EphemeralKeyStorage

	// FormatProvider formats protected values; a DefaultFormatProvider when nil.
	FormatProvider hkdfguard.EncryptedFormatProvider

	// EphemeralKeyRotation is how often a ring with ephemeral keys rotates them: at least
	// MinEphemeralKeyRotation, or DefaultEphemeralKeyRotation when zero. With native ephemeral keys,
	// keep it below the native policy's encrypt_max_age_seconds, so early rotation stays the
	// exception, and the retention below its max_age_seconds.
	EphemeralKeyRotation time.Duration

	// DisableEphemeralKeyRotation keeps the ephemeral key built at startup current until the
	// process restarts, or until it can no longer encrypt: early rotation still happens.
	DisableEphemeralKeyRotation bool

	// EphemeralKeyRetention is how long a superseded ephemeral key stays registered for
	// decryption before the ring closes and removes it: at least MinEphemeralKeyRetention, or
	// DefaultEphemeralKeyRetention when zero.
	EphemeralKeyRetention time.Duration

	// Logger receives an entry for every ephemeral key rotation, early rotation, failed rotation
	// and retirement.
	Logger *slog.Logger

	// Test hooks: rotation ticks the test sends, and a callback after each rotation attempt.
	rotationTicks <-chan time.Time
	afterRotate   func()
}

func (c *Config) algorithmOf(a hkdfguard.AeadAlgorithm) hkdfguard.AeadAlgorithm {
	if a != 0 {
		return a
	}
	if c.Algorithm != 0 {
		return c.Algorithm
	}
	return hkdfguard.DefaultAeadAlgorithm
}

// resolvedKeyFile is a KeyFile with its absolute path and algorithm.
type resolvedKeyFile struct {
	version   int
	path      string
	algorithm hkdfguard.AeadAlgorithm
}

func (c *Config) validate() ([]resolvedKeyFile, error) {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalidConfig}, args...)...)
	}
	nativeEphemeral := c.EphemeralKeyStorage == hkdfguard.EphemeralKeysNative
	switch {
	case c.CryptoProviderFactory == nil:
		return nil, invalid("a CryptoProviderFactory is required")
	case len(c.KeyFiles) == 0 && len(c.EphemeralKeys) == 0:
		return nil, invalid("at least one key file or ephemeral key is required")
	case c.ServiceName == "" && len(c.KeyFiles) > 0:
		return nil, invalid("a ServiceName is required with key files")
	case c.ServiceName == "" && nativeEphemeral && len(c.EphemeralKeys) > 0:
		return nil, invalid("a ServiceName is required with native ephemeral keys")
	case c.EphemeralKeyStorage != hkdfguard.EphemeralKeysManaged && !nativeEphemeral:
		return nil, invalid("EphemeralKeyStorage %d is not Managed or Native", int(c.EphemeralKeyStorage))
	case c.EphemeralKeyRotation != 0 && c.EphemeralKeyRotation < MinEphemeralKeyRotation:
		return nil, invalid("EphemeralKeyRotation must be at least %v, got %v", MinEphemeralKeyRotation, c.EphemeralKeyRotation)
	case c.EphemeralKeyRetention != 0 && c.EphemeralKeyRetention < MinEphemeralKeyRetention:
		return nil, invalid("EphemeralKeyRetention must be at least %v, got %v", MinEphemeralKeyRetention, c.EphemeralKeyRetention)
	}
	if c.ServiceName != "" {
		if err := hkdfguard.ValidateServiceName(c.ServiceName); err != nil {
			return nil, err
		}
	}
	for _, a := range []hkdfguard.AeadAlgorithm{c.algorithmOf(0)} {
		if err := hkdfguard.CheckAeadAlgorithm(a); err != nil {
			return nil, invalid("Algorithm: %v", err)
		}
	}

	seen := map[int]bool{}
	duplicate := func(version int) error {
		if seen[version] {
			return invalid("version %d is registered more than once", version)
		}
		seen[version] = true
		return nil
	}

	// filepath.Abs works on the string alone; nothing else is done with the path. One DEK under two
	// version numbers would be one key counted twice, so the same file at two versions is refused.
	// This catches a configuration mistake, by the absolute path as given: it can't see that a hard
	// link, a copy, or another case names the same DEK, since only the native library looks at key
	// files.
	keyFiles := make([]resolvedKeyFile, 0, len(c.KeyFiles))
	versionByPath := map[string]int{}
	for _, keyFile := range c.KeyFiles {
		if err := duplicate(keyFile.Version); err != nil {
			return nil, err
		}
		if strings.TrimSpace(keyFile.Path) == "" || strings.ContainsRune(keyFile.Path, 0) {
			return nil, invalid("key file version %d has no usable path", keyFile.Version)
		}
		path, err := filepath.Abs(keyFile.Path)
		if err != nil {
			return nil, invalid("key file version %d: %v", keyFile.Version, err)
		}
		samePath := path
		if runtime.GOOS == "windows" {
			samePath = strings.ToLower(path)
		}
		if other, ok := versionByPath[samePath]; ok {
			return nil, invalid("key file '%s' is registered at versions %d and %d; each key file holds one DEK and belongs at one version", printable.Text(path), other, keyFile.Version)
		}
		versionByPath[samePath] = keyFile.Version
		algorithm := c.algorithmOf(keyFile.Algorithm)
		if err := hkdfguard.CheckAeadAlgorithm(algorithm); err != nil {
			return nil, invalid("key file version %d: %v", keyFile.Version, err)
		}
		keyFiles = append(keyFiles, resolvedKeyFile{version: keyFile.Version, path: path, algorithm: algorithm})
	}
	for _, key := range c.EphemeralKeys {
		if err := duplicate(key.Version); err != nil {
			return nil, err
		}
		if err := hkdfguard.CheckAeadAlgorithm(c.algorithmOf(key.Algorithm)); err != nil {
			return nil, invalid("ephemeral key version %d: %v", key.Version, err)
		}
	}

	ephemeralVersions := make([]int, len(c.EphemeralKeys))
	for i, key := range c.EphemeralKeys {
		ephemeralVersions[i] = key.Version
	}
	keyFileVersions := make([]int, len(keyFiles))
	for i, keyFile := range keyFiles {
		keyFileVersions[i] = keyFile.version
	}
	if version, superseded := keyFileSupersededByRotation(keyFileVersions, ephemeralVersions, c.DisableEphemeralKeyRotation); superseded {
		return nil, invalid("key file version %d is above every ephemeral version, so the first scheduled rotation would replace it as the current version and new values would be encrypted under a key that does not survive a restart; configure the ephemeral key at a version above every key file, or disable ephemeral key rotation", version)
	}
	slices.SortFunc(keyFiles, func(a, b resolvedKeyFile) int { return a.version - b.version })
	return keyFiles, nil
}

// keyFileSupersededByRotation returns the highest key file version, and true when scheduled
// ephemeral key rotation would supersede it: rotation adds each key above the current version, so
// a key file above every ephemeral version would be replaced as current by an ephemeral key at the
// first rotation.
func keyFileSupersededByRotation(keyFileVersions, ephemeralVersions []int, rotationDisabled bool) (int, bool) {
	if len(ephemeralVersions) == 0 || len(keyFileVersions) == 0 || rotationDisabled {
		return 0, false
	}
	highestKeyFile := math.MinInt
	for _, version := range keyFileVersions {
		highestKeyFile = max(highestKeyFile, version)
	}
	return highestKeyFile, highestKeyFile > slices.Max(ephemeralVersions)
}

// Build opens each key file, creates each ephemeral key, and returns the populated KeyRing. It
// validates config first, opening no file and creating no key when it is invalid - including the
// same key file at two versions, or a key file above every ephemeral version while ephemeral key
// rotation is enabled. Opening a key file runs every check its first encryption would, so a
// missing, untrusted or unusable key file fails Build, not the first Encrypt. If anything fails
// partway - a key file the native library refuses, a version registered twice, ctx cancelled -
// every key created so far is closed and the error returned.
func Build(ctx context.Context, config Config) (*KeyRing, error) {
	keyFiles, err := config.validate()
	if err != nil {
		return nil, err
	}
	// A build cancelled before it starts creates nothing.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ring := NewKeyRing(config.FormatProvider)
	if err := populate(ctx, ring, &config, keyFiles); err != nil {
		_ = ring.Close()
		return nil, err
	}
	return ring, nil
}

func populate(ctx context.Context, ring *KeyRing, config *Config, keyFiles []resolvedKeyFile) error {
	factory := config.CryptoProviderFactory
	for _, keyFile := range keyFiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		provider, err := factory.OpenKeyFile(ctx, config.ServiceName, keyFile.path, keyFile.algorithm)
		if err != nil {
			return err
		}
		if err := addOwned(ctx, ring, keyFile.version, NewKey(provider)); err != nil {
			return err
		}
	}
	if len(config.EphemeralKeys) == 0 {
		return nil
	}

	// Every ephemeral key, at Build and at each rotation, is made here.
	nativeEphemeral := config.EphemeralKeyStorage == hkdfguard.EphemeralKeysNative
	service := config.ServiceName
	createKey := func(ctx context.Context, algorithm hkdfguard.AeadAlgorithm) (*Key, error) {
		var provider hkdfguard.CryptoProvider
		var err error
		if nativeEphemeral {
			provider, err = factory.CreateNativeEphemeral(ctx, service, algorithm)
		} else {
			provider, err = factory.CreateEphemeral(algorithm)
		}
		if err != nil {
			return nil, err
		}
		return NewKey(provider), nil
	}

	versions := make([]int, 0, len(config.EphemeralKeys))
	for _, ephemeral := range config.EphemeralKeys {
		if err := ctx.Err(); err != nil {
			return err
		}
		key, err := createKey(ctx, config.algorithmOf(ephemeral.Algorithm))
		if err != nil {
			return err
		}
		if err := addOwned(ctx, ring, ephemeral.Version, key); err != nil {
			return err
		}
		versions = append(versions, ephemeral.Version)
	}

	// Retention and early rotation apply with or without the schedule.
	var interval time.Duration
	if !config.DisableEphemeralKeyRotation {
		interval = config.EphemeralKeyRotation
		if interval == 0 {
			interval = DefaultEphemeralKeyRotation
		}
	}
	retention := config.EphemeralKeyRetention
	if retention == 0 {
		retention = DefaultEphemeralKeyRetention
	}
	ring.configureRotation(interval, retention, versions, config.algorithmOf(0), createKey, config.Logger,
		config.rotationTicks, config.afterRotate)
	return nil
}

func addOwned(ctx context.Context, ring *KeyRing, version int, key *Key) error {
	if err := ring.Add(ctx, version, key); err != nil {
		_ = key.Close()
		return err
	}
	return nil
}
