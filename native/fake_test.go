package native

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/runsecure/hkdfguard-go"
)

// fakeLibrary is an in-memory kmsLibrary that behaves as the native library does where the tests
// need it to: AES-256-GCM and ChaCha20-Poly1305 in the value form, under a key derived from the key
// file path (or wrapped payload) and the algorithm, so a value opens only under the key and
// algorithm that sealed it. Each hook, when set, returns a status to answer with instead (0 to go
// on as usual).
type fakeLibrary struct {
	// caps is the library's function groups; capsSet false means Aead|Hardening|Wrapped, which is
	// what the macOS and Windows 0.9.4 libraries export.
	caps    Capabilities
	capsSet bool

	encryptHook  func(keyFilePath string, aad []byte) int32
	decryptHook  func(keyFilePath string) int32
	generateHook func(service string) int32
	releaseHook  func() int32

	// scribble, when set, has a failing encrypt or decrypt hook leave this byte in every byte of
	// its output, as a library that doesn't clean up after itself might.
	scribble byte

	// secretFiles maps a path to the wrapped payload it holds; secrets maps service, NUL, name,
	// NUL, payload to the secret it unwraps to.
	secretFiles map[string][]byte
	secrets     map[string][]byte

	harden   func() int32
	describe func(int32) string

	mu              sync.Mutex
	hardenCalls     int
	lastHardenFlags *uint32
	encryptCalls    int
	decryptCalls    int
	generated       int
	released        [][]byte // a copy of each payload released
	lastPlaintext   []byte   // the plaintext slice of the last encrypt, as passed
}

func (f *fakeLibrary) scribbleOn(output []byte) {
	if f.scribble != 0 {
		for i := range output {
			output[i] = f.scribble
		}
	}
}

func withCaps(caps Capabilities) *fakeLibrary { return &fakeLibrary{caps: caps, capsSet: true} }

func (f *fakeLibrary) capabilities() Capabilities {
	if f.capsSet {
		return f.caps
	}
	return CapabilityAead | CapabilityHardening | CapabilityWrapped
}

func fakeAEAD(identity string, algorithm int32) cipher.AEAD {
	key := sha256.Sum256([]byte(identity + "\x00" + string(rune('0'+algorithm))))
	if hkdfguard.AeadAlgorithm(algorithm) == hkdfguard.ChaCha20Poly1305 {
		aead, _ := chacha20poly1305.New(key[:])
		return aead
	}
	block, _ := aes.NewCipher(key[:])
	aead, _ := cipher.NewGCM(block)
	return aead
}

func (f *fakeLibrary) seal(identity string, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	if !hkdfguard.AeadAlgorithm(algorithm).Valid() {
		return errAlgorithmUnsupported, 0
	}
	length := AeadValueLength(len(plaintext))
	if len(value) < length+1 {
		return errBufferTooSmall, int32(length + 1)
	}
	aead := fakeAEAD(identity, algorithm)
	sealed := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	_, _ = rand.Read(sealed)
	sealed = aead.Seal(sealed, sealed, plaintext, aad)
	base64.StdEncoding.Encode(value, sealed)
	value[length] = 0
	return statusOK, int32(length)
}

func (f *fakeLibrary) open(identity string, algorithm int32, aad, value, plaintext []byte) (int32, int32) {
	if !hkdfguard.AeadAlgorithm(algorithm).Valid() {
		return errAlgorithmUnsupported, 0
	}
	sealed, err := base64.StdEncoding.DecodeString(string(value))
	if err != nil || len(sealed) < AeadOverhead {
		return errCiphertextMalformed, 0
	}
	aead := fakeAEAD(identity, algorithm)
	opened, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], aad)
	if err != nil {
		hkdfguard.Wipe(plaintext)
		return errCiphertextAuthFailed, 0
	}
	if len(plaintext) < len(opened) {
		return errBufferTooSmall, int32(len(opened))
	}
	return statusOK, int32(copy(plaintext, opened))
}

func (f *fakeLibrary) encrypt(service, keyFilePath string, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	f.mu.Lock()
	f.encryptCalls++
	f.lastPlaintext = plaintext
	f.mu.Unlock()
	if f.encryptHook != nil {
		if status := f.encryptHook(keyFilePath, aad); status != statusOK {
			f.scribbleOn(value)
			return status, 0
		}
	}
	return f.seal(service+"\x00"+keyFilePath, algorithm, aad, plaintext, value)
}

func (f *fakeLibrary) decrypt(service, keyFilePath string, algorithm int32, aad, value, plaintext []byte) (int32, int32) {
	f.mu.Lock()
	f.decryptCalls++
	f.mu.Unlock()
	if f.decryptHook != nil {
		if status := f.decryptHook(keyFilePath); status != statusOK {
			f.scribbleOn(plaintext)
			return status, 0
		}
	}
	return f.open(service+"\x00"+keyFilePath, algorithm, aad, value, plaintext)
}

func (f *fakeLibrary) generateAndWrapDEK(service string, payload []byte) (int32, int32) {
	if f.generateHook != nil {
		if status := f.generateHook(service); status != statusOK {
			return status, 0
		}
	}
	const length = 120
	if len(payload) < length {
		return errBufferTooSmall, length
	}
	_, _ = rand.Read(payload[:length])
	f.mu.Lock()
	f.generated++
	f.mu.Unlock()
	return statusOK, length
}

func (f *fakeLibrary) encryptWrapped(service string, payload []byte, algorithm int32, aad, plaintext, value []byte) (int32, int32) {
	f.mu.Lock()
	f.encryptCalls++
	f.lastPlaintext = plaintext
	f.mu.Unlock()
	if f.encryptHook != nil {
		if status := f.encryptHook("", aad); status != statusOK {
			f.scribbleOn(value)
			return status, 0
		}
	}
	return f.seal(service+"\x00wrapped\x00"+string(payload), algorithm, aad, plaintext, value)
}

func (f *fakeLibrary) decryptWrapped(service string, payload []byte, algorithm int32, aad, value, plaintext []byte) (int32, int32) {
	f.mu.Lock()
	f.decryptCalls++
	f.mu.Unlock()
	if f.decryptHook != nil {
		if status := f.decryptHook(""); status != statusOK {
			f.scribbleOn(plaintext)
			return status, 0
		}
	}
	return f.open(service+"\x00wrapped\x00"+string(payload), algorithm, aad, value, plaintext)
}

func (f *fakeLibrary) releaseWrappedKey(_ string, payload []byte) int32 {
	f.mu.Lock()
	f.released = append(f.released, append([]byte(nil), payload...))
	f.mu.Unlock()
	if f.releaseHook != nil {
		return f.releaseHook()
	}
	return statusOK
}

func (f *fakeLibrary) releases() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.released...)
}

func (f *fakeLibrary) openSecretFile(path string, wrapped []byte) (int32, int32) {
	payload, ok := f.secretFiles[path]
	if !ok {
		return errFileNotFound, 0
	}
	if len(wrapped) < len(payload) {
		return errBufferTooSmall, int32(len(payload))
	}
	return statusOK, int32(copy(wrapped, payload))
}

func (f *fakeLibrary) unwrapSecret(service, secretName string, wrapped, secret []byte) (int32, int32) {
	value, ok := f.secrets[service+"\x00"+secretName+"\x00"+string(wrapped)]
	if !ok {
		return errPayloadAuthFailed, 0
	}
	if len(secret) < len(value) {
		return errBufferTooSmall, int32(len(value))
	}
	return statusOK, int32(copy(secret, value))
}

// addSecret makes path hold a payload that unwraps to secret for service and name only.
func (f *fakeLibrary) addSecret(service, name, path, secret string) {
	if f.secretFiles == nil {
		f.secretFiles, f.secrets = map[string][]byte{}, map[string][]byte{}
	}
	payload := "wrapped:" + strings.ToUpper(name) + ":" + path
	f.secretFiles[path] = []byte(payload)
	f.secrets[service+"\x00"+name+"\x00"+payload] = []byte(secret)
}

func (f *fakeLibrary) describeStatus(status int32) string {
	if f.describe != nil {
		return f.describe(status)
	}
	return describeStatus(status)
}

func (f *fakeLibrary) hardenProcess(flags uint32) int32 {
	f.mu.Lock()
	f.hardenCalls++
	f.lastHardenFlags = &flags
	f.mu.Unlock()
	if f.harden != nil {
		return f.harden()
	}
	return statusOK
}

// fakeFactory is a Factory over library, guarded as the host library is.
func fakeFactory(library *fakeLibrary, opts ...Option) *Factory {
	f := NewFactory(opts...)
	f.load = func() (kmsLibrary, error) { return guarded{library}, nil }
	return f
}
