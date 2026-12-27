package diagnostics

import (
	"context"
	"fmt"
	"log/slog"
)

// LevelCritical is the slog level for unrecoverable conditions (the .NET port's LogLevel.Critical).
const LevelCritical = slog.LevelError + 4

// Log record attribute keys. Event IDs and names match the .NET port's LoggerMessage EventIds and
// method names, so log-based alerts translate across ports.
const (
	LogKeyEventID     = "event.id"
	LogKeyEventName   = "event.name"
	LogKeyError       = "error"
	LogKeyKeyFilePath = "hkdfguard.key_file.path"
	// LogKeyKey is what events 15-19 say the native key is: its service and key file, or that it
	// is a native ephemeral key.
	LogKeyKey = "hkdfguard.key"
)

// Structured-log helpers shared by every component that accepts an optional *slog.Logger. A nil
// logger is a no-op, and nothing is formatted when the logger has the level disabled.
// SensitiveOperationLogged is only worth calling when Component.SensitiveLoggingEnabled is set,
// while OperationFailed is unconditional - failures are always worth logging.

// SensitiveOperationLogged logs, at debug level, that operationName completed for name.
func SensitiveOperationLogged(ctx context.Context, logger *slog.Logger, operationName, name string) {
	logEvent(ctx, logger, slog.LevelDebug, 1, "SensitiveOperationLogged", nil,
		func() string { return fmt.Sprintf("%s completed for %s.", operationName, name) },
		slog.String(string(AttrOperationName), operationName),
		slog.String(string(AttrName), name))
}

// OperationFailed logs, at error level, that operationName failed with err.
func OperationFailed(ctx context.Context, logger *slog.Logger, operationName string, err error) {
	logEvent(ctx, logger, slog.LevelError, 2, "OperationFailed", err,
		func() string { return fmt.Sprintf("%s failed.", operationName) },
		slog.String(string(AttrOperationName), operationName))
}

// EphemeralKeyRotated logs that a rotation added a fresh ephemeral key, which is now
// the current version.
func EphemeralKeyRotated(ctx context.Context, logger *slog.Logger, keyVersion int) {
	logEvent(ctx, logger, slog.LevelInfo, 6, "EphemeralKeyRotated", nil,
		func() string { return fmt.Sprintf("Ephemeral key rotated: version %d is now current.", keyVersion) },
		slog.Int(string(AttrKeyVersion), keyVersion))
}

// EphemeralKeyRotationFailed logs that a rotation could not add a new key; the current
// version stays in use and the next interval tries again.
func EphemeralKeyRotationFailed(ctx context.Context, logger *slog.Logger, keyVersion int, err error) {
	logEvent(ctx, logger, slog.LevelError, 7, "EphemeralKeyRotationFailed", err,
		func() string {
			return fmt.Sprintf("Ephemeral key rotation failed; version %d stays current until the next attempt.", keyVersion)
		},
		slog.Int(string(AttrKeyVersion), keyVersion))
}

// EphemeralKeyRetired logs that a superseded ephemeral key's retention ran out: it has been
// removed from the ring and disposed, so values encrypted under it can no longer be decrypted.
func EphemeralKeyRetired(ctx context.Context, logger *slog.Logger, keyVersion int) {
	logEvent(ctx, logger, slog.LevelInfo, 8, "EphemeralKeyRetired", nil,
		func() string {
			return fmt.Sprintf("Ephemeral key retired: version %d has been removed and its key zeroed; values encrypted under it no longer decrypt.", keyVersion)
		},
		slog.Int(string(AttrKeyVersion), keyVersion))
}

// EphemeralKeyRetirementFailed logs that a retired ephemeral key was removed from the ring but
// disposing it failed.
func EphemeralKeyRetirementFailed(ctx context.Context, logger *slog.Logger, keyVersion int, err error) {
	logEvent(ctx, logger, slog.LevelError, 9, "EphemeralKeyRetirementFailed", err,
		func() string {
			return fmt.Sprintf("Ephemeral key version %d was removed from the ring, but disposing it failed.", keyVersion)
		},
		slog.Int(string(AttrKeyVersion), keyVersion))
}

// EncryptionBudgetWarning logs that a key has performed enough encryptions to cross the warning
// threshold of its encryption budget; once it reaches the limit it refuses to encrypt, so rotate it
// before then.
func EncryptionBudgetWarning(ctx context.Context, logger *slog.Logger, encryptionCount, encryptionLimit int64) {
	logEvent(ctx, logger, slog.LevelWarn, 10, "EncryptionBudgetWarning", nil,
		func() string {
			return fmt.Sprintf("This key has performed %d encryptions of its %d limit; rotate it before the limit, when it stops encrypting.", encryptionCount, encryptionLimit)
		},
		slog.Int64(string(AttrEncryptionCount), encryptionCount),
		slog.Int64(string(AttrEncryptionLimit), encryptionLimit))
}

// Event IDs 3-5 (the refresh loop's) and 11-12 (key file age) belonged to code the native library
// replaced; they are not reused.

// EphemeralKeyRotationStarted logs that an early ephemeral key rotation started because the current
// version could no longer encrypt - its encryption budget, or the native policy's
// encrypt_max_age_seconds - followed by EphemeralKeyRotated or EphemeralKeyRotationFailed.
func EphemeralKeyRotationStarted(ctx context.Context, logger *slog.Logger, keyVersion int, reason string) {
	logEvent(ctx, logger, slog.LevelInfo, 14, "EphemeralKeyRotationStarted", nil,
		func() string {
			return fmt.Sprintf("Early ephemeral key rotation started: version %d can no longer encrypt (%s).", keyVersion, reason)
		},
		slog.Int(string(AttrKeyVersion), keyVersion))
}

// Events 15-19 are a native key's state, logged by the native module's provider once per change,
// never per call. The native library audits each of these too. key describes the key - its service
// and key file, or that it is a native ephemeral key - never its payload.

// NativeKeyAccessSuspended logs that the native library could not refresh a key and its policy
// fails closed: calls under it fail until a refresh succeeds.
func NativeKeyAccessSuspended(ctx context.Context, logger *slog.Logger, key string) {
	logEvent(ctx, logger, LevelCritical, 15, "NativeKeyAccessSuspended", nil,
		func() string {
			return fmt.Sprintf("Key access suspended for %s: the native library could not refresh it and its policy fails closed. Calls fail until a refresh succeeds; see the native audit log.", key)
		},
		slog.String(LogKeyKey, key))
}

// NativeKeyAccessResumed logs that a call under a key the native library had suspended succeeded.
func NativeKeyAccessResumed(ctx context.Context, logger *slog.Logger, key string) {
	logEvent(ctx, logger, slog.LevelInfo, 16, "NativeKeyAccessResumed", nil,
		func() string { return fmt.Sprintf("Key access resumed for %s.", key) },
		slog.String(LogKeyKey, key))
}

// NativeEncryptionLimitReached logs that a native key reached its encryption budget: it no longer
// encrypts, and still decrypts.
func NativeEncryptionLimitReached(ctx context.Context, logger *slog.Logger, key string) {
	logEvent(ctx, logger, slog.LevelError, 17, "NativeEncryptionLimitReached", nil,
		func() string {
			return fmt.Sprintf("%s has reached its encryption limit: it no longer encrypts; values under it still decrypt.", key)
		},
		slog.String(LogKeyKey, key))
}

// NativeKeyRotationRequired logs that a native key passed the policy's [payloads]
// encrypt_max_age_seconds: it no longer encrypts, and still decrypts. remedy says what happens next.
func NativeKeyRotationRequired(ctx context.Context, logger *slog.Logger, key, remedy string) {
	logEvent(ctx, logger, LevelCritical, 18, "NativeKeyRotationRequired", nil,
		func() string {
			return fmt.Sprintf("%s has passed the native policy's encrypt_max_age_seconds and no longer encrypts; values under it still decrypt. %s", key, remedy)
		},
		slog.String(LogKeyKey, key))
}

// NativePayloadExpired logs that a native key passed the policy's [payloads] max_age_seconds, or its
// DEK is dated in the future: it neither encrypts nor decrypts.
func NativePayloadExpired(ctx context.Context, logger *slog.Logger, key string) {
	logEvent(ctx, logger, LevelCritical, 19, "NativePayloadExpired", nil,
		func() string {
			return fmt.Sprintf("%s has passed the native policy's max_age_seconds, or its DEK is dated in the future: it no longer encrypts or decrypts.", key)
		},
		slog.String(LogKeyKey, key))
}

// logEvent writes one record when logger is non-nil and has level enabled, building the message
// only then. err, when non-nil, is attached under LogKeyError.
func logEvent(ctx context.Context, logger *slog.Logger, level slog.Level, eventID int, eventName string, err error, message func() string, attrs ...slog.Attr) {
	if logger == nil || !logger.Enabled(ctx, level) {
		return
	}

	all := make([]slog.Attr, 0, len(attrs)+3)
	all = append(all, slog.Int(LogKeyEventID, eventID), slog.String(LogKeyEventName, eventName))
	all = append(all, attrs...)
	if err != nil {
		all = append(all, slog.Any(LogKeyError, err))
	}
	logger.LogAttrs(ctx, level, message(), all...)
}
