package hkdfguard

import "encoding/base64"

const (
	// AeadNonceSize and AeadTagSize are the random nonce before, and the authentication tag after,
	// the ciphertext inside every value, for both algorithms.
	AeadNonceSize = 12
	AeadTagSize   = 16

	// AeadOverhead is how many bytes longer a decoded value is than its plaintext.
	AeadOverhead = AeadNonceSize + AeadTagSize

	// AeadMaxPlaintextLength is the largest plaintext the native library encrypts: its value, with
	// a NUL, still fits a C int. Every provider refuses more.
	AeadMaxPlaintextLength = 1_610_612_705

	// AeadMinValueLength is the shortest value: that of an empty plaintext.
	AeadMinValueLength = 40
)

// AeadValueLength is the length of the value of an n-byte plaintext: the base64 characters of
// nonce ‖ ciphertext ‖ tag, 4 * ((n + 28 + 2) / 3).
func AeadValueLength(n int) int { return 4 * ((n + AeadOverhead + 2) / 3) }

// MaxPlaintextLength is an upper bound on the plaintext in a value of valueLength bytes:
// max(0, valueLength / 4 * 3 - 28). It is exact for a canonical value with no padding, and at most
// two bytes over otherwise.
func MaxPlaintextLength(valueLength int) int {
	return max(0, valueLength/4*3-AeadOverhead)
}

// IsCanonicalValue reports whether value is canonical, padded, standard base64 - the only form the
// native library accepts and every provider writes: a multiple of four characters of the standard
// alphabet, padding present and only at the end, and the unused bits of the last character zero.
// Whitespace, line endings and the URL-safe alphabet are refused. It says nothing about length
// beyond that; a value shorter than AeadMinValueLength is canonical but holds no ciphertext.
func IsCanonicalValue[T ~[]byte | ~string](value T) bool {
	n := len(value)
	if n%4 != 0 {
		return false
	}
	padding := 0
	if n > 0 && value[n-1] == '=' {
		padding++
		if value[n-2] == '=' {
			padding++
		}
	}
	for i := 0; i < n-padding; i++ {
		if base64Index(value[i]) < 0 {
			return false
		}
	}
	switch padding {
	case 1: // 2 bytes in 3 characters: the last one's low 2 bits are unused
		return base64Index(value[n-2])&0x3 == 0
	case 2: // 1 byte in 2 characters: the last one's low 4 bits are unused
		return base64Index(value[n-3])&0xF == 0
	}
	return true
}

func base64Index(c byte) int {
	switch {
	case 'A' <= c && c <= 'Z':
		return int(c - 'A')
	case 'a' <= c && c <= 'z':
		return int(c-'a') + 26
	case '0' <= c && c <= '9':
		return int(c-'0') + 52
	case c == '+':
		return 62
	case c == '/':
		return 63
	}
	return -1
}

// EncodeValue writes the value of sealed (nonce ‖ ciphertext ‖ tag) into value as canonical base64
// and returns its length. value must hold base64.StdEncoding.EncodedLen(len(sealed)) bytes.
func EncodeValue(sealed, value []byte) int {
	base64.StdEncoding.Encode(value, sealed)
	return base64.StdEncoding.EncodedLen(len(sealed))
}

// DecodeValue decodes a canonical value into sealed, returning its length and false - with nothing
// written - for a value that isn't canonical (IsCanonicalValue). sealed must hold
// len(value) / 4 * 3 bytes.
func DecodeValue(value, sealed []byte) (int, bool) {
	if !IsCanonicalValue(value) || len(sealed) < len(value)/4*3 {
		return 0, false
	}
	n, err := base64.StdEncoding.Strict().Decode(sealed, value)
	if err != nil {
		Wipe(sealed)
		return 0, false
	}
	return n, true
}
