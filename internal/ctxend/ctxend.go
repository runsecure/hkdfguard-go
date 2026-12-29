// Package ctxend tells whether a call failed because its context ended.
package ctxend

import (
	"context"
	"time"
)

// Err is ctx's error, or context.DeadlineExceeded when ctx's deadline has passed but the timer that
// ends ctx hasn't fired yet. gRPC compares the deadline with the clock itself, so a call can fail with
// DEADLINE_EXCEEDED a moment before ctx.Err reports it.
func Err(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !deadline.After(time.Now()) {
		return context.DeadlineExceeded
	}
	return nil
}
