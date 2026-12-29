package vaulttls

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/runsecure/hkdfguard-go/diagnostics"
)

// LogEnvironmentCA warns that variable, an environment variable, chose the CAs that verify Vault's
// certificate; it names the variable, never its value. The event ID and name are the .NET port's Vault
// package's, as in every port: its IDs are its own, so this isn't the root module's retired event 4. A
// nil logger is slog.Default().
func LogEnvironmentCA(ctx context.Context, logger *slog.Logger, variable string) {
	if logger == nil {
		logger = slog.Default()
	}
	logger.LogAttrs(ctx, slog.LevelWarn,
		fmt.Sprintf("The certificate authorities trusted to vouch for Vault come from the environment (%s), not from the operating system or the application.", variable),
		slog.Int(diagnostics.LogKeyEventID, 4), slog.String(diagnostics.LogKeyEventName, "CertificateAuthoritiesFromEnvironment"),
		slog.String("variable", variable))
}
