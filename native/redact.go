package native

import (
	"fmt"
	"io"
	"log/slog"
)

// redactedProvider is what a Provider prints as, whatever the verb: fmt and log/slog would
// otherwise write out its fields, a native ephemeral key's wrapped payload among them.
const redactedProvider = "native.Provider(redacted)"

// String describes the provider without its payload.
func (*Provider) String() string { return redactedProvider }

// GoString describes the provider without its payload, for %#v.
func (*Provider) GoString() string { return redactedProvider }

// Format writes the provider's description, without its payload, for every verb.
func (*Provider) Format(state fmt.State, _ rune) { _, _ = io.WriteString(state, redactedProvider) }

// LogValue describes the provider, without its payload, to log/slog.
func (*Provider) LogValue() slog.Value { return slog.StringValue(redactedProvider) }
