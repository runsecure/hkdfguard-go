//go:build !linux

package pipelineagent

import (
	"errors"
	"testing"

	"github.com/runsecure/hkdfguard-go"
)

func TestStart_IsUnsupportedOffLinux(t *testing.T) {
	if _, err := Start(t.Context(), Options{}); !errors.Is(err, hkdfguard.ErrUnsupported) {
		t.Errorf("Start: %v; want hkdfguard.ErrUnsupported", err)
	}
}
