package ctxend

import (
	"context"
	"errors"
	"testing"
	"time"
)

// lateContext is a context whose deadline is set but whose timer hasn't fired.
type lateContext struct {
	context.Context
	deadline time.Time
}

func (c lateContext) Deadline() (time.Time, bool) { return c.deadline, true }

func TestErr(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, test := range map[string]struct {
		ctx  context.Context
		want error
	}{
		"no deadline":                   {t.Context(), nil},
		"deadline ahead":                {lateContext{t.Context(), time.Now().Add(time.Hour)}, nil},
		"deadline passed, not yet over": {lateContext{t.Context(), time.Now().Add(-time.Millisecond)}, context.DeadlineExceeded},
		"cancelled":                     {cancelled, context.Canceled},
		"cancelled, deadline passed":    {lateContext{cancelled, time.Now().Add(-time.Millisecond)}, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Err(test.ctx); !errors.Is(got, test.want) {
				t.Errorf("Err is %v; want %v", got, test.want)
			}
		})
	}
}
