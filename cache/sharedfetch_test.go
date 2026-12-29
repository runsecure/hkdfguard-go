package cache

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// lateContext is a context whose deadline has passed but whose timer hasn't fired: its Err is nil.
type lateContext struct{ context.Context }

func (lateContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

// A lookup waiting on a fetch that failed at its starter's deadline fetches again, even when the
// fetch saw the deadline before the starter's context did.
func TestAWaiter_FetchesAgain_WhenTheStartersDeadlinePassed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches sharedFetches
		release := make(chan struct{})
		go func() {
			_, _ = fetches.do(lateContext{t.Context()}, "k", func(context.Context) (bool, error) {
				<-release
				return false, errors.New("the starter's deadline")
			})
		}()
		synctest.Wait()

		var populated bool
		var err error
		go func() {
			populated, err = fetches.do(t.Context(), "k", func(context.Context) (bool, error) { return true, nil })
		}()
		synctest.Wait()
		close(release)
		synctest.Wait()

		if !populated || err != nil {
			t.Fatalf("got %v, %v; want the waiter's own fetch", populated, err)
		}
	})
}
