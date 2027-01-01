package native

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Formatting or logging a provider, with any verb, writes none of its wrapped payload.
func TestProvider_FormattedOrLogged_NeverShowsThePayload(t *testing.T) {
	provider := &Provider{payload: bytes.Repeat([]byte{0xA7}, 32)}
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("m", "value", provider)
	outputs := []string{log.String()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d"} {
		outputs = append(outputs, fmt.Sprintf(verb, provider))
	}
	for _, output := range outputs {
		if !strings.Contains(output, redactedProvider) || strings.Contains(output, "167 167") || strings.Contains(strings.ToLower(output), "a7") {
			t.Errorf("got %q", output)
		}
	}
}
