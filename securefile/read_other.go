//go:build !windows && !linux && !darwin

package securefile

import (
	"context"
	"time"
)

// openOnPlatform is never reached here: platformSupport refuses this platform first.
func openOnPlatform(context.Context, string, KeyFileTrust, string, bool, func(readFunc, string, time.Time) error) error {
	return unsupported("Trusted files are read on Windows, Linux and macOS only.")
}
