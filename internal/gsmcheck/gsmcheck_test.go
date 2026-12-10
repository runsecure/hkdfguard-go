package gsmcheck

import (
	"strings"
	"testing"
)

func TestResponse_RequiresTheChecksumOfAPayload(t *testing.T) {
	const name, version = "item", "projects/1/secrets/item/versions/3"
	payload := []byte("value")
	right, wrong := CRC32C(payload), CRC32C(payload)^1
	for label, tc := range map[string]struct {
		responseName string
		checksum     *int64
		payload      []byte
		refusal      string
	}{
		"matches":                   {version, &right, payload, ""},
		"doesn't match":             {version, &wrong, payload, "doesn't match its CRC32C"},
		"no checksum":               {version, nil, payload, "without its CRC32C"},
		"no payload, no checksum":   {version, nil, nil, ""},
		"another secret's response": {"projects/1/secrets/other/versions/3", &right, payload, "answered a request"},
	} {
		reason := Response(name, tc.responseName, tc.checksum, tc.payload)
		if (tc.refusal == "") != (reason == "") || !strings.Contains(reason, tc.refusal) {
			t.Errorf("%s: %q; want %q", label, reason, tc.refusal)
		}
	}
}
