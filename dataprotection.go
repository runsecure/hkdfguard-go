package hkdfguard

import (
	"context"
	"io"
)

// DataEncryptionKey is one data encryption key (DEK) and the one AeadAlgorithm it is used with: it
// AEAD-encrypts and decrypts byte payloads under it, bound to optional Additional Authenticated
// Data (nil means none). Ciphertexts travel in the value form (see CryptoProvider): the base64
// text a stored value holds after enc::v<n>::, as ASCII bytes.
//
// Encrypt consumes its plaintext. The plaintext slice is zeroed before Encrypt returns, whether or
// not it succeeds, so a secret handed in is never left behind in the caller's buffer. Callers that
// still need the value afterwards must pass a copy. Decrypt never modifies its value.
type DataEncryptionKey interface {
	// Algorithm is the one algorithm this key is used with.
	Algorithm() AeadAlgorithm

	// Encrypt encrypts plaintext under this key, bound to aad, and returns its value, sized
	// exactly. plaintext is zeroed before this returns.
	Encrypt(ctx context.Context, plaintext, aad []byte) ([]byte, error)

	// EncryptTo is Encrypt into a buffer of the caller's, of at least ValueBufferLength bytes,
	// returning the value's length - for callers that format straight from a buffer.
	EncryptTo(ctx context.Context, plaintext, aad, value []byte) (int, error)

	// ValueBufferLength is the buffer EncryptTo needs for plaintextLength bytes of plaintext.
	ValueBufferLength(plaintextLength int) int

	// Decrypt authenticates and decrypts a value encrypted with the same aad, writing the
	// plaintext into result - of at least MaxPlaintextLength(len(value)) bytes - and returning
	// the number of bytes written. The caller owns result and should zero it (Wipe) once done.
	Decrypt(ctx context.Context, value, aad, result []byte) (int, error)
}

// KeyRing is a set of data encryption keys tracked by version, one of which is current. Anything
// that encrypts asks for the current key on every operation, so it follows rotation
// automatically; anything that decrypts asks for the exact version the value was encrypted under,
// so values encrypted before a rotation still decrypt.
type KeyRing interface {
	// CurrentVersion returns the version new values are encrypted under - the highest one
	// registered - or ErrNoCurrentKey if none is.
	CurrentVersion() (int, error)

	// Current returns the current version together with its key, read atomically, or
	// ErrNoCurrentKey if none is registered.
	Current(ctx context.Context) (int, DataEncryptionKey, error)

	// Get returns the key registered for version, or an error wrapping ErrKeyNotFound.
	Get(ctx context.Context, version int) (DataEncryptionKey, error)

	// TryGet returns the key registered for version, and false on a miss.
	TryGet(ctx context.Context, version int) (DataEncryptionKey, bool)
}

// RotationNotifier is implemented by a KeyRing that can say when a newly added version supersedes
// the current one - a rotation. A ProtectedCache uses it to re-encrypt what it holds under the new
// key while the old one still decrypts. A ring that doesn't implement it is never asked; caches
// over it keep their values under the key they were written with.
type RotationNotifier interface {
	// AddRotationCallback registers onRotated, called with the new current version each time an
	// added version supersedes the current one. Callbacks run synchronously, after the version is
	// current and before the rotation retires any key, so the old key still decrypts throughout.
	// A callback's panic is recovered and ignored. The ring holds onRotated until remove is
	// called, so a registrant that must stay collectable captures itself weakly (weak.Pointer).
	AddRotationCallback(onRotated func(version int)) (remove func())
}

// KeyTrackingValue is an encrypted value together with the key version it was encrypted under -
// what an EncryptedFormatProvider formats into, and parses back out of, the stored string.
type KeyTrackingValue struct {
	// KeyVersion is the KeyRing version whose key encrypted Value.
	KeyVersion int

	// Value is the ciphertext in the value form: the canonical base64 of nonce ‖ ciphertext ‖ tag,
	// as ASCII bytes - exactly the text after enc::v<n>::. A key decrypts it as it is.
	Value []byte
}

// EncryptedFormatProvider converts between a KeyTrackingValue and the string it is stored as.
type EncryptedFormatProvider interface {
	// Format renders value as its stored string.
	Format(ctx context.Context, value KeyTrackingValue) (string, error)

	// Parse reads a stored string back into the value it was formatted from.
	Parse(ctx context.Context, encrypted string) (KeyTrackingValue, error)

	// MaxDecryptedLength computes an upper bound on the decrypted plaintext's length in bytes
	// from the value's length alone, without decoding it (MaxPlaintextLength), so the actual
	// decrypted length is this value or less - always safe to size a result buffer to.
	MaxDecryptedLength(ctx context.Context, encrypted string) (int, error)
}

// DataProtector is a named, string-level data protector: the name given at construction is used
// as the Additional Authenticated Data for every Encrypt/Decrypt, binding a protected value to the
// purpose it was protected for so it can't be reused under a different one. Encrypt/Decrypt
// resolve the actual DataEncryptionKey to use from a KeyRing, rather than holding one key
// permanently.
//
// Plaintext travels as []byte (UTF-8), never as a string, because a string can't be zeroed.
type DataProtector interface {
	// Encrypt encrypts plaintext and formats the result via the configured
	// EncryptedFormatProvider. plaintext is not zeroed: the caller owns it and should Wipe it
	// once done (any copy made inside this call is zeroed).
	Encrypt(ctx context.Context, plaintext []byte) (string, error)

	// Decrypt parses a formatted encrypted string via the configured EncryptedFormatProvider and
	// decrypts it directly into result, returning the number of bytes written.
	Decrypt(ctx context.Context, encrypted string, result []byte) (int, error)

	// MaxDecryptedLength computes an upper bound on how many bytes Decrypt will write for
	// encrypted, so a result buffer can be sized without decrypting first.
	MaxDecryptedLength(ctx context.Context, encrypted string) (int, error)
}

// PipelineValueEncryptor is all a pipeline's secret writers need of whatever holds the run's data
// encryption key (DEK): each value encrypted, bound to its name. It says nothing about where the DEK
// is or how it is delivered. Every PipelineDataProtector is one, holding its DEK in this process, and
// so is cryptoprovider/pipelineagent's Agent, whose DEK stays in the hkdfguard-pipeline tool's agent
// process and never reaches Go.
type PipelineValueEncryptor interface {
	// Encrypt encrypts plaintext bound to secretIdentifier and formats the result, as
	// PipelineDataProtector's Encrypt does. plaintext is not zeroed: the caller owns it and should
	// Wipe it once done. Fails with ErrInvalidConfigurationKey if secretIdentifier is empty.
	Encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error)
}

// Every PipelineDataProtector can be given to a pipeline's secret writer.
var _ PipelineValueEncryptor = PipelineDataProtector(nil)

// PipelineDataProtector is a short-lived, string-level protector for a pipeline runner, which has
// no native library. Unlike DataProtector, it is not bound to one purpose: every Encrypt/Decrypt
// names the secret it's protecting, so one instance - and therefore one key - can protect many
// secrets, each bound to its own identifier. It generates a single in-memory DEK for its whole
// lifetime, uses it with one AeadAlgorithm, stamps every value with KeyVersion, and hands the DEK
// over once the pipeline is done, to the hkdfguard tool that wraps it on the host
// ("hkdfguard wrap --dek-stdin") or seals it for the host ("hkdfguard seal-dek --dek-stdin").
// Close zeroes the DEK.
//
// The DEK exists in memory only and is persisted only on the host: no API accepts one, so every
// run makes a new DEK and no DEK is ever shared by two runs. It must never be written to a secret
// store, a pipeline variable, an artifact, a cache or a log. The host must register the key file
// at KeyVersion with the same Algorithm: deliver both with the key file, as its KeyFiles entry.
//
// The secret identifier is the configuration key the value will be stored under - its full path,
// e.g. "ConnectionStrings:Admin". It's bound into the value as Additional Authenticated Data via
// ConfigurationAAD, the same rule encrypted configuration reads with, so once this key is wrapped
// and registered at KeyVersion, the configuration reader reveals the value - and a value copied
// under any other key fails authentication. Identifiers are case-insensitive for ASCII letters
// only (see ConfigurationPurpose).
type PipelineDataProtector interface {
	io.Closer

	// KeyVersion is the version stamped on every value - the version this key will be
	// registered under.
	KeyVersion() int

	// Algorithm is the one algorithm the DEK is used with - the one the host must configure for
	// its key file.
	Algorithm() AeadAlgorithm

	// Encrypt encrypts plaintext bound to secretIdentifier, and formats the result via the
	// configured EncryptedFormatProvider. plaintext is not zeroed: the caller owns it and should
	// Wipe it once done. Fails with ErrInvalidConfigurationKey if secretIdentifier is empty.
	Encrypt(ctx context.Context, plaintext []byte, secretIdentifier string) (string, error)

	// Decrypt parses and decrypts a formatted value directly into result, verifying it was
	// encrypted for secretIdentifier, and returns the number of bytes written. Fails with
	// ErrInvalidConfigurationKey if secretIdentifier is empty.
	Decrypt(ctx context.Context, encrypted, secretIdentifier string, result []byte) (int, error)

	// MaxDecryptedLength returns an upper bound on how many bytes Decrypt will write for encrypted.
	MaxDecryptedLength(ctx context.Context, encrypted string) (int, error)

	// KeyBase64 returns the DEK, base64-encoded, for handing to the hkdfguard tool at the end of
	// the pipeline - the DEK, never a key derived from it, whatever the algorithm. The slice is a buffer the protector owns and zeroes on
	// Close: consume it before closing, and never convert it to a string. Pass it to the wrap tool
	// on standard input (--dek-stdin), never as a command-line argument or environment variable,
	// which process listings and logs capture.
	KeyBase64() []byte

	// WriteDEK writes the DEK to destination exactly as the hkdfguard tool's --dek-stdin reads it -
	// its base64 form as ASCII, with no line ending - and then flushes destination if it has a
	// Flush() error method. For the tool's standard input, local or remote: the stdin of
	// "hkdfguard seal-dek ... --dek-stdin" in the pipeline (signed delivery, preferred), or of
	// "hkdfguard wrap ... --dek-stdin" / "ssh -T host sudo -n hkdfguard wrap ... --dek-stdin".
	// The bytes are written from a buffer zeroed once the write and flush complete; no string is
	// ever made of them. Pass the pipe itself - exec.Cmd.StdinPipe's writer, say - and never a
	// buffering writer such as a *bufio.Writer or bytes.Buffer, which keeps a copy of the key that
	// nothing wipes. destination is left open: close it afterwards, so the tool sees the end of its
	// input. ctx is checked before anything is written. Fails with ErrClosed once the protector is
	// closed.
	WriteDEK(ctx context.Context, destination io.Writer) error
}

// SecretPipelineWriter is the end of a provisioning pipeline that delivers secrets from a secret
// store as one encrypted file per secret - the folder layout cache/filepersecret reads at runtime -
// before a durable KEK exists. An implementation is given the secrets to pull and a
// PipelineValueEncryptor when it is created; PullSecrets reads each secret and encrypts it at once,
// bound to its file name, keeping only the encrypted value; WriteProtectedSecretFiles then writes
// one file per secret, or WriteJSONSecrets one JSON file of them all (the file
// cache/jsonsecretsfile reads) - each also to an io.Writer, as a tar archive of the files or as the
// JSON, for a remote command's stdin. No key ring is involved: the protector's key is the only one,
// and it is handed to the native platform's wrap process once the files are written.
//
// The protector belongs to the caller and is never closed by the writer. Closing the writer
// releases whatever connection to the secret store it owns.
type SecretPipelineWriter interface {
	io.Closer

	// ProtectedSecrets is every secret pulled, by file name: its value encrypted by the protector
	// and formatted, as its file will hold it. Empty until PullSecrets completes. The map is a copy:
	// changing it changes nothing in the writer.
	ProtectedSecrets() map[string]string

	// PullSecrets reads every secret the writer was created with and encrypts each value, keeping it
	// in ProtectedSecrets - replacing whatever an earlier pull kept. ctx cancels the reads. A secret
	// with no value is reported with an error once every other secret has been kept; any other
	// failure keeps nothing.
	PullSecrets(ctx context.Context) error

	// WriteProtectedSecretFiles writes every secret in ProtectedSecrets as a file in folderPath -
	// absolute or relative to the working directory - creating the folder if it doesn't exist: the
	// file named for it, holding its encrypted, formatted value as UTF-8. By default a file already
	// there by that name is replaced; with ReplaceExisting(false) nothing is written if any of the
	// names is already in the folder. It fails when folderPath is empty or no pull has completed.
	WriteProtectedSecretFiles(folderPath string, options ...WriteFilesOption) error

	// WriteJSONSecrets writes every secret in ProtectedSecrets to one JSON file at filePath -
	// absolute or relative to the working directory - creating its folder if it doesn't exist: a
	// single object with a member per secret, its file name mapped to its encrypted, formatted
	// value. A file already there is replaced. It fails when filePath is empty or no pull has
	// completed.
	WriteJSONSecrets(filePath string) error

	// WriteProtectedSecretFilesTo writes every secret in ProtectedSecrets to destination as a tar
	// archive of the files WriteProtectedSecretFiles would write - for a remote tar to unpack, e.g.
	// the stdin of "ssh -T host sudo -n tar -x --no-same-owner -f - -C folder". That tar replaces
	// files itself: to keep a run from replacing another's, unpack into a folder just emptied, or
	// use GNU tar's --keep-old-files. destination is
	// flushed (when it has a Flush() error method) and left open: close it afterwards, so tar sees
	// the end of its input. ctx cancels the write. It fails when destination is nil or no pull has
	// completed.
	WriteProtectedSecretFilesTo(ctx context.Context, destination io.Writer) error

	// WriteJSONSecretsTo writes every secret in ProtectedSecrets to destination as the JSON object
	// WriteJSONSecrets would write - for a remote command to store, e.g. the stdin of
	// "ssh -T host sudo -n tee /etc/app/secrets.json". destination is flushed (when it has a
	// Flush() error method) and left open: close it afterwards. ctx cancels the write. It fails
	// when destination is nil or no pull has completed.
	WriteJSONSecretsTo(ctx context.Context, destination io.Writer) error
}

// WriteFilesOption changes how SecretPipelineWriter.WriteProtectedSecretFiles writes.
type WriteFilesOption func(*WriteFilesSettings)

// WriteFilesSettings is what WriteFilesOptions resolve to (NewWriteFilesSettings).
type WriteFilesSettings struct {
	// ReplaceExisting is whether a file already in the folder by a secret's file name is replaced:
	// true by default. False writes nothing if any of the names is already there - as a file,
	// folder, link or anything else, ignoring ASCII case - and never replaces a file that appears
	// while writing.
	ReplaceExisting bool
}

// ReplaceExisting sets WriteFilesSettings.ReplaceExisting.
func ReplaceExisting(replace bool) WriteFilesOption {
	return func(s *WriteFilesSettings) { s.ReplaceExisting = replace }
}

// NewWriteFilesSettings applies options, in order, to the defaults.
func NewWriteFilesSettings(options ...WriteFilesOption) WriteFilesSettings {
	settings := WriteFilesSettings{ReplaceExisting: true}
	for _, option := range options {
		if option != nil {
			option(&settings)
		}
	}
	return settings
}
