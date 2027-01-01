package googlesecretmanager

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/runsecure/hkdfguard-go/internal/gsmcheck"
	"github.com/runsecure/hkdfguard-go/pipeline/internal/pipelinetest"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// lateContext is a context whose deadline has passed but whose timer hasn't fired: its Err is nil.
type lateContext struct{ context.Context }

func (lateContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

// gRPC can report a passed deadline before the context does.
func TestFailed_MatchesADeadlineGRPCSawFirst(t *testing.T) {
	err := gsmcheck.Failed(lateContext{t.Context()}, "item", status.Error(codes.DeadlineExceeded, "late"))

	if !errors.Is(err, context.DeadlineExceeded) || status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("got %v; want context.DeadlineExceeded and the gRPC status", err)
	}
}

// A DEADLINE_EXCEEDED that isn't the context's own is the server's, and doesn't match.
func TestFailed_TheServersOwnDeadline_IsntTheContexts(t *testing.T) {
	err := gsmcheck.Failed(t.Context(), "item", status.Error(codes.DeadlineExceeded, "the server's"))

	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v; want no match with context.DeadlineExceeded", err)
	}
}

func TestAnUnprintableProjectID_IsEscapedInTheError(t *testing.T) {
	_, err := New(t.Context(), "p\nlevel=ERROR", pipelinetest.NewProtector(t), []string{"item"}, Options{})
	if !errors.Is(err, ErrInvalidArgument) || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), `p\nlevel=ERROR`) {
		t.Fatalf("got %q; want ErrInvalidArgument naming the project escaped", err)
	}
}
