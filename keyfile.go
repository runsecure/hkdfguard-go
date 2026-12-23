package hkdfguard

import "errors"

// ErrInvalidKeyFile reports a key file, or protected-secret file, the native library refused as not
// holding what it should: too short or too long, holding what looks like an unwrapped key, or not
// well formed. A file written by an hkdfguard build before 0.9.4's payload change is refused this
// way too, and must be wrapped again.
var ErrInvalidKeyFile = errors.New("hkdfguard: invalid key file")
