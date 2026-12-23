package securefile

import (
	"context"
	"time"
)

// busyKind is why an attempt to open a file failed, as far as trying again is concerned.
type busyKind int

const (
	notBusy      busyKind = iota // anything else: never tried again
	sharedBusy                   // another process holds the file open without sharing it for reading
	oplockedBusy                 // another process holds an opportunistic lock on it that it hasn't released yet
)

// sharingRetryDelays are the waits before each further attempt at a file another process holds
// open without sharing it (Windows), as the Node port waits: a process that holds it only briefly,
// such as one replacing it, is waited out; one that keeps it open fails the read in well under a
// second.
var sharingRetryDelays = []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond}

// Opening a file another process holds an opportunistic lock on starts the lock's release and
// completes at once (FILE_COMPLETE_IF_OPLOCKED) rather than waiting, without limit, for the holder
// to give it up. The open is tried again every oplockRetryDelay until oplockWait has passed - the
// Node port's open timeout - then fails.
const (
	oplockWait       = 5 * time.Second
	oplockRetryDelay = 50 * time.Millisecond
)

// busyClock is the time and the waits whileBusy uses; real time but in the tests.
type busyClock struct {
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
}

var realClock = busyClock{now: time.Now, sleep: sleepContext}

// sleepContext waits d, or until ctx ends, returning ctx's error then.
func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// whileBusy calls attempt, and again while it fails only because another process holds the file
// (kindOf): after each of sharingRetryDelays for a file held without sharing, and every
// oplockRetryDelay until oplockWait has passed for one held under an opportunistic lock. Once the
// waits are spent the last failure is returned. Any other failure is returned at once, and ctx's
// error if it ends first - checked before every attempt after the first.
func whileBusy(ctx context.Context, clock busyClock, attempt func() error, kindOf func(error) busyKind) error {
	start := clock.now()
	shared := 0
	for {
		err := attempt()
		if err == nil {
			return nil
		}
		var delay time.Duration
		switch kindOf(err) {
		case sharedBusy:
			if shared >= len(sharingRetryDelays) {
				return err
			}
			delay = sharingRetryDelays[shared]
			shared++
		case oplockedBusy:
			left := oplockWait - clock.now().Sub(start)
			if left <= 0 {
				return err
			}
			delay = min(oplockRetryDelay, left)
		default:
			return err
		}
		if err := clock.sleep(ctx, delay); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}
