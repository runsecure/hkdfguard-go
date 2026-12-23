package securefile

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

var (
	errShared   = errors.New("shared")
	errOplocked = errors.New("oplocked")
	errOther    = errors.New("other")
)

func kindOfTestError(err error) busyKind {
	switch {
	case errors.Is(err, errShared):
		return sharedBusy
	case errors.Is(err, errOplocked):
		return oplockedBusy
	default:
		return notBusy
	}
}

// fakeClock advances only when slept on, and records every wait.
type fakeClock struct {
	at    time.Time
	waits []time.Duration
}

func (c *fakeClock) clock() busyClock {
	return busyClock{
		now: func() time.Time { return c.at },
		sleep: func(ctx context.Context, d time.Duration) error {
			c.waits = append(c.waits, d)
			c.at = c.at.Add(d)
			return ctx.Err()
		},
	}
}

// attempts fails with each of errs in turn, then succeeds; calls counts the attempts.
func attempts(errs []error, calls *int) func() error {
	return func() error {
		*calls++
		if *calls <= len(errs) {
			return errs[*calls-1]
		}
		return nil
	}
}

func TestWhileBusy_SucceedsAtOnce_WithoutWaiting(t *testing.T) {
	fake, calls := &fakeClock{}, 0
	if err := whileBusy(context.Background(), fake.clock(), attempts(nil, &calls), kindOfTestError); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(fake.waits) != 0 {
		t.Errorf("calls %d, waits %v; want 1 call and no wait", calls, fake.waits)
	}
}

func TestWhileBusy_ReturnsAnyOtherFailureAtOnce(t *testing.T) {
	fake, calls := &fakeClock{}, 0
	err := whileBusy(context.Background(), fake.clock(), attempts([]error{errOther}, &calls), kindOfTestError)
	if !errors.Is(err, errOther) || calls != 1 || len(fake.waits) != 0 {
		t.Errorf("err %v, calls %d, waits %v; want errOther after 1 call and no wait", err, calls, fake.waits)
	}
}

func TestWhileBusy_WaitsOutABriefSharingViolation(t *testing.T) {
	fake, calls := &fakeClock{}, 0
	if err := whileBusy(context.Background(), fake.clock(), attempts([]error{errShared, errShared}, &calls), kindOfTestError); err != nil {
		t.Fatal(err)
	}
	if want := sharingRetryDelays[:2]; calls != 3 || !slices.Equal(fake.waits, want) {
		t.Errorf("calls %d, waits %v; want 3 calls and waits %v", calls, fake.waits, want)
	}
}

func TestWhileBusy_GivesUpOnAHeldFile_AfterEveryDelay(t *testing.T) {
	fake, calls := &fakeClock{}, 0
	held := slices.Repeat([]error{errShared}, 100)
	err := whileBusy(context.Background(), fake.clock(), attempts(held, &calls), kindOfTestError)
	if !errors.Is(err, errShared) {
		t.Fatalf("err %v; want the sharing violation", err)
	}
	if calls != len(sharingRetryDelays)+1 || !slices.Equal(fake.waits, sharingRetryDelays) {
		t.Errorf("calls %d, waits %v; want %d calls and waits %v", calls, fake.waits, len(sharingRetryDelays)+1, sharingRetryDelays)
	}
	var total time.Duration
	for _, d := range fake.waits {
		total += d
	}
	if total >= time.Second {
		t.Errorf("a held file was retried for %v; want well under a second", total)
	}
}

func TestWhileBusy_RetriesAnOplockUntilReleased(t *testing.T) {
	fake, calls := &fakeClock{}, 0
	if err := whileBusy(context.Background(), fake.clock(), attempts([]error{errOplocked, errOplocked, errOplocked}, &calls), kindOfTestError); err != nil {
		t.Fatal(err)
	}
	if calls != 4 || len(fake.waits) != 3 {
		t.Errorf("calls %d, waits %v; want 4 calls and 3 waits", calls, fake.waits)
	}
}

func TestWhileBusy_GivesUpOnAnOplock_AfterTheWait(t *testing.T) {
	fake, calls := &fakeClock{}, 0
	held := slices.Repeat([]error{errOplocked}, 10000)
	err := whileBusy(context.Background(), fake.clock(), attempts(held, &calls), kindOfTestError)
	if !errors.Is(err, errOplocked) {
		t.Fatalf("err %v; want the oplock failure", err)
	}
	var total time.Duration
	for _, d := range fake.waits {
		if d <= 0 || d > oplockRetryDelay {
			t.Errorf("waited %v; want each wait in (0, %v]", d, oplockRetryDelay)
		}
		total += d
	}
	if total != oplockWait {
		t.Errorf("waited %v in all; want exactly %v", total, oplockWait)
	}
	if want := int(oplockWait/oplockRetryDelay) + 1; calls != want {
		t.Errorf("calls %d; want %d", calls, want)
	}
}

func TestWhileBusy_StopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fake, calls := &fakeClock{}, 0
	clock := fake.clock()
	sleep := clock.sleep
	clock.sleep = func(ctx context.Context, d time.Duration) error {
		cancel()
		return sleep(ctx, d)
	}
	err := whileBusy(ctx, clock, attempts(slices.Repeat([]error{errOplocked}, 100), &calls), kindOfTestError)
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Errorf("err %v, calls %d; want context.Canceled after 1 call", err, calls)
	}
}

func TestSleepContext_ReturnsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v; want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("took %v", elapsed)
	}
	if err := sleepContext(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
}
