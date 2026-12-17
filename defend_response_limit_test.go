package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// S2-14: concurrent responses are bounded by the limiter; excess queue
// (and say so), they do not run all at once.
func TestResponseLimiterBoundsConcurrency(t *testing.T) {
	var logs atomic.Int64
	limiter := newResponseLimiter(2, func(string, ...interface{}) { logs.Add(1) })
	release := make(chan struct{})
	var running, maxRunning atomic.Int64
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			limiter.run(func() {
				n := running.Add(1)
				for {
					if m := maxRunning.Load(); n <= m || maxRunning.CompareAndSwap(m, n) {
						break
					}
				}
				<-release
				running.Add(-1)
			})
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && running.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // let the queueing actually happen
	if got := running.Load(); got != 2 {
		t.Fatalf("running = %d, want exactly the bound (2)", got)
	}
	if logs.Load() == 0 {
		t.Error("excess responses queued silently; want a visible queueing log")
	}
	close(release)
	wg.Wait()
	if got := maxRunning.Load(); got > 2 {
		t.Errorf("max concurrent responses = %d, want <= 2", got)
	}
	if got := limiter.inflight.Load(); got != 0 {
		t.Errorf("inflight after completion = %d, want 0", got)
	}
	if limiter.queued.Load() == 0 {
		t.Error("queued counter = 0, want the number of responses that had to wait")
	}
}
