package dek

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/runsecure/hkdfguard-go"
	"github.com/runsecure/hkdfguard-go/internal/printable"
	"github.com/runsecure/hkdfguard-go/internal/secretjson"
)

// MaxEphemeralKeyRotationHours is the largest Options.EphemeralKeyRotationHours - the .NET port's
// timer limit, kept here so one configuration file is valid for every port.
const MaxEphemeralKeyRotationHours = 1193

// ErrInvalidOptions reports Options that break a rule; the error lists every rule broken.
var ErrInvalidOptions = errors.New("dek: invalid options")

// Options is the file-loadable form of Config: plain data, in the units and with the field names
// of the .NET port's HkdfGuardOptions, so the same "HkdfGuard" section of an appsettings.json
// configures both ports. It carries no behavior: the CryptoProviderFactory a ring needs is supplied
// to Config, which turns Options into a Config. Refresh, fail-open and key age are the native
// policy's, not settings here.
type Options struct {
	// ServiceName is the service whose KEK protects the ring's key files and native ephemeral keys.
	// Required with key files, or with EphemeralKeyStorage "Native".
	ServiceName string `json:"ServiceName"`

	// Algorithm is the ring's default algorithm, "Aes256Gcm" (when unset) or "ChaCha20Poly1305",
	// for keys that name none.
	Algorithm string `json:"Algorithm,omitempty"`

	// EphemeralKeyStorage is "Managed" (when unset) or "Native"; see Config.EphemeralKeyStorage.
	EphemeralKeyStorage string `json:"EphemeralKeyStorage,omitempty"`

	// EphemeralKeyRotationHours is how many hours (1 to MaxEphemeralKeyRotationHours) between
	// ephemeral key rotations. Unset keeps DefaultEphemeralKeyRotation. Can't be combined with
	// DisableEphemeralKeyRotation.
	EphemeralKeyRotationHours *int `json:"EphemeralKeyRotationHours,omitempty"`

	// DisableEphemeralKeyRotation keeps the ephemeral key built at startup current.
	DisableEphemeralKeyRotation bool `json:"DisableEphemeralKeyRotation,omitempty"`

	// EphemeralKeyRetentionHours is how many hours (at least 1) a superseded ephemeral key stays
	// registered for decryption. Unset keeps DefaultEphemeralKeyRetention.
	EphemeralKeyRetentionHours *int `json:"EphemeralKeyRetentionHours,omitempty"`

	// KeyFiles are versions whose wrapped DEK is read from a file.
	KeyFiles []KeyFileOptions `json:"KeyFiles,omitempty"`

	// EphemeralKeys are versions whose DEK is generated at startup and never written to disk.
	EphemeralKeys []int `json:"EphemeralKeys,omitempty"`
}

// KeyFileOptions pairs a version with the path of its key file, and the algorithm its DEK is used
// with - the entry a pipeline run emits with the key file it delivers, so the two can't drift apart.
type KeyFileOptions struct {
	Version int    `json:"Version"`
	Path    string `json:"Path"`

	// Algorithm is "Aes256Gcm" or "ChaCha20Poly1305"; unset takes Options.Algorithm.
	Algorithm string `json:"Algorithm,omitempty"`
}

// Validate checks every rule Build enforces, plus what can be caught earlier with a clearer
// message: a valid ServiceName, a path for every key file, and no version registered twice. It
// returns nil, or an error wrapping ErrInvalidOptions that lists every rule broken.
func (o Options) Validate() error {
	var failures []string
	fail := func(format string, args ...any) { failures = append(failures, fmt.Sprintf(format, args...)) }

	native := false
	if o.EphemeralKeyStorage != "" {
		storage, err := hkdfguard.ParseEphemeralKeyStorage(o.EphemeralKeyStorage)
		if err != nil {
			fail("EphemeralKeyStorage must be Managed or Native.")
		}
		native = storage == hkdfguard.EphemeralKeysNative
	}
	switch {
	case strings.TrimSpace(o.ServiceName) == "" && len(o.KeyFiles) > 0:
		fail("ServiceName is invalid: A service name is required with key files.")
	case strings.TrimSpace(o.ServiceName) == "" && native && len(o.EphemeralKeys) > 0:
		fail("ServiceName is invalid: A service name is required with native ephemeral keys.")
	case o.ServiceName != "":
		if err := hkdfguard.ValidateServiceName(o.ServiceName); err != nil {
			fail("ServiceName is invalid: %s", strings.TrimPrefix(err.Error(), hkdfguard.ErrInvalidServiceName.Error()+": "))
		}
	}
	if o.Algorithm != "" {
		if _, err := hkdfguard.ParseAeadAlgorithm(o.Algorithm); err != nil {
			fail("Algorithm must be Aes256Gcm or ChaCha20Poly1305.")
		}
	}

	if o.EphemeralKeyRotationHours != nil && (*o.EphemeralKeyRotationHours < 1 || *o.EphemeralKeyRotationHours > MaxEphemeralKeyRotationHours) {
		fail("EphemeralKeyRotationHours must be between 1 and %d.", MaxEphemeralKeyRotationHours)
	}
	if o.EphemeralKeyRetentionHours != nil && *o.EphemeralKeyRetentionHours < 1 {
		fail("EphemeralKeyRetentionHours must be at least 1.")
	}
	if o.DisableEphemeralKeyRotation && o.EphemeralKeyRotationHours != nil {
		fail("DisableEphemeralKeyRotation and EphemeralKeyRotationHours can't both be set: one turns rotation off, the other schedules it.")
	}
	if len(o.KeyFiles) == 0 && len(o.EphemeralKeys) == 0 {
		fail("At least one key file or ephemeral key is required.")
	}

	seen := map[int]int{}
	var order []int
	for _, keyFile := range o.KeyFiles {
		if strings.TrimSpace(keyFile.Path) == "" {
			fail("KeyFiles version %d is missing a path.", keyFile.Version)
		}
		if keyFile.Algorithm != "" {
			if _, err := hkdfguard.ParseAeadAlgorithm(keyFile.Algorithm); err != nil {
				fail("KeyFiles version %d has an unknown algorithm; it must be Aes256Gcm or ChaCha20Poly1305.", keyFile.Version)
			}
		}
		if seen[keyFile.Version]++; seen[keyFile.Version] == 2 {
			order = append(order, keyFile.Version)
		}
	}
	for _, version := range o.EphemeralKeys {
		if seen[version]++; seen[version] == 2 {
			order = append(order, version)
		}
	}
	for _, version := range order {
		fail("Version %d is registered more than once across KeyFiles/EphemeralKeys.", version)
	}
	keyFileVersions := make([]int, len(o.KeyFiles))
	for i, keyFile := range o.KeyFiles {
		keyFileVersions[i] = keyFile.Version
	}
	if version, superseded := keyFileSupersededByRotation(keyFileVersions, o.EphemeralKeys, o.DisableEphemeralKeyRotation); superseded {
		fail("KeyFiles version %d is above every ephemeral version, so the first scheduled rotation would replace it as the current version and new values would be encrypted under a key that does not survive a restart. Configure the ephemeral key at a version above every key file, or set DisableEphemeralKeyRotation.", version)
	}

	if len(failures) == 0 {
		return nil
	}
	return fmt.Errorf("%w:\n  %s", ErrInvalidOptions, strings.Join(failures, "\n  "))
}

// Config validates o and returns the Config it describes, with factory - the behavior Options
// can't carry as data. Settings o leaves unset keep Config's defaults. Further fields
// (FormatProvider, Logger) can be set on the result before calling Build.
func (o Options) Config(factory hkdfguard.CryptoProviderFactory) (Config, error) {
	if err := o.Validate(); err != nil {
		return Config{}, err
	}

	config := Config{
		CryptoProviderFactory:       factory,
		ServiceName:                 o.ServiceName,
		DisableEphemeralKeyRotation: o.DisableEphemeralKeyRotation,
	}
	if o.Algorithm != "" {
		config.Algorithm, _ = hkdfguard.ParseAeadAlgorithm(o.Algorithm)
	}
	if o.EphemeralKeyStorage != "" {
		config.EphemeralKeyStorage, _ = hkdfguard.ParseEphemeralKeyStorage(o.EphemeralKeyStorage)
	}
	if o.EphemeralKeyRotationHours != nil {
		config.EphemeralKeyRotation = time.Duration(*o.EphemeralKeyRotationHours) * time.Hour
	}
	if o.EphemeralKeyRetentionHours != nil {
		config.EphemeralKeyRetention = time.Duration(*o.EphemeralKeyRetentionHours) * time.Hour
	}
	for _, keyFile := range o.KeyFiles {
		entry := KeyFile{Version: keyFile.Version, Path: keyFile.Path}
		if keyFile.Algorithm != "" {
			entry.Algorithm, _ = hkdfguard.ParseAeadAlgorithm(keyFile.Algorithm)
		}
		config.KeyFiles = append(config.KeyFiles, entry)
	}
	for _, version := range o.EphemeralKeys {
		config.EphemeralKeys = append(config.EphemeralKeys, EphemeralKey{Version: version})
	}
	return config, nil
}

// OptionsFromJSON reads Options from section of a JSON document - e.g. the "HkdfGuard" section of
// an appsettings.json, or a nested path such as "Security:HkdfGuard". Section names match ignoring
// case, and an empty section reads the whole document. A document with two members matching a
// section name - "HkdfGuard" and "hkdfguard", say - is refused rather than one chosen, and so is a
// document naming any member twice in one object. Field names match ignoring case and unknown
// fields are ignored, as .NET's configuration binder does. The result is not validated; Config
// does that.
func OptionsFromJSON(document []byte, section string) (Options, error) {
	// encoding/json keeps the last of two members of one name: refused anywhere in the document, as
	// .NET's configuration refuses it. Option names aren't secret, so it is named.
	if json.Valid(document) {
		if name, dup := secretjson.DuplicateMember(document); dup {
			return Options{}, fmt.Errorf("dek: the JSON document names '%s' more than once in one object", printable.Text(name))
		}
	}
	raw := json.RawMessage(document)
	if section != "" {
		for _, name := range strings.Split(section, ":") {
			var object map[string]json.RawMessage
			if err := json.Unmarshal(raw, &object); err != nil {
				return Options{}, fmt.Errorf("dek: reading options section '%s': %w", printable.Text(section), err)
			}
			var matched []string
			for key, value := range object {
				if strings.EqualFold(key, name) {
					raw = value
					matched = append(matched, key)
				}
			}
			switch len(matched) {
			case 0:
				return Options{}, fmt.Errorf("dek: the JSON document has no '%s' section", printable.Text(section))
			case 1:
			default:
				slices.Sort(matched)
				return Options{}, fmt.Errorf("dek: the JSON document's '%s' section is ambiguous: %q all match '%s' ignoring case", printable.Text(section), matched, printable.Text(name))
			}
		}
	}

	var options Options
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&options); err != nil {
		return Options{}, fmt.Errorf("dek: reading options section '%s': %w", printable.Text(section), err)
	}
	return options, nil
}
