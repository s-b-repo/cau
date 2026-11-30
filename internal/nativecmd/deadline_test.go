package nativecmd

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// The retry is a contract, and these are the cases that matter: it happens when
// the caller's deadline ended an otherwise healthy run, it does not happen when
// the command itself failed, and it does not happen when the caller has gone
// away. A cold Windows host is not reproducible in CI, so the cases are pinned
// here rather than left to whatever the runner does that day.

func TestRetryOnDeadlineRepeatswhenTheDeadlineEndedTheRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	var calls atomic.Int32
	var secondContextHadBudget atomic.Bool
	out, warned, err := retryOnDeadline(ctx, func(c context.Context) ([]byte, bool, error) {
		switch calls.Add(1) {
		case 1:
			// A cold start: longer than the caller's whole budget.
			<-c.Done()
			return nil, false, errors.New("signal: killed")
		default:
			if deadline, ok := c.Deadline(); ok && time.Until(deadline) > 0 {
				secondContextHadBudget.Store(true)
			}
			return []byte("warm output"), false, nil
		}
	})

	if err != nil {
		t.Fatalf("the warm attempt should have succeeded, got %v", err)
	}
	if string(out) != "warm output" {
		t.Errorf("got output %q, want the warm attempt's", out)
	}
	if warned {
		t.Error("the warm attempt wrote no stderr")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("ran %d times, want 2", got)
	}
	if !secondContextHadBudget.Load() {
		t.Error("the retry was given a context with no budget left, so it could not have succeeded")
	}
}

func TestRetryOnDeadlineDoesNotRepeatACommandThatFailedItself(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	var calls atomic.Int32
	sentinel := errors.New("the cmdlet does not exist")
	out, _, err := retryOnDeadline(ctx, func(context.Context) ([]byte, bool, error) {
		calls.Add(1)
		return []byte("partial"), false, sentinel
	})

	if !errors.Is(err, sentinel) {
		t.Fatalf("got %v, want the command's own error kept", err)
	}
	if string(out) != "partial" {
		t.Errorf("got output %q, want the failed attempt's kept for its warnings", out)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ran %d times, want 1: a command that failed on its own fails again", got)
	}
}

func TestRetryOnDeadlineDoesNotRepeatACancelldedCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var calls atomic.Int32
	_, _, err := retryOnDeadline(ctx, func(context.Context) ([]byte, bool, error) {
		calls.Add(1)
		return nil, false, errors.New("signal: killed")
	})

	if err == nil {
		t.Fatal("a cancelled caller still reports an error")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ran %d times, want 1: a cancelled caller is not a cold start", got)
	}
}

func TestRetryOnDeadlineWithoutADattenRepeatIsLeftAlone(t *testing.T) {
	ctx := context.Background()

	var calls atomic.Int32
	_, _, err := retryOnDeadline(ctx, func(context.Context) ([]byte, bool, error) {
		calls.Add(1)
		return nil, false, errors.New("signal: killed")
	})

	if err == nil {
		t.Fatal("a failure without a deadline still reports an error")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ran %d times, want 1: there is no spent budget to repeat on", got)
	}
}
