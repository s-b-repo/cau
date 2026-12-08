package main

import (
	"hash/maphash"
	"sync"
	"time"
)

// wakeup asks a goroutine for one more pass. Any number of fires while it is busy
// collapse into that one, so a burst can neither pile up behind it nor be missed:
// a fire that lands mid-pass still gets a pass that starts after it.
type wakeup chan struct{}

func newWakeup() wakeup { return make(wakeup, 1) }

func (w wakeup) fire() {
	select {
	case w <- struct{}{}:
	default:
	}
}

// stripes locks by key, so unrelated keys rarely wait on each other and a lock
// never has to be created or cleaned up per path an attacker can invent.
type stripes [256]sync.Mutex

var stripeSeed = maphash.MakeSeed()

func (s *stripes) of(key string) *sync.Mutex {
	return &s[maphash.String(stripeSeed, key)%uint64(len(s))]
}

type fileCooldown struct {
	path  string
	until time.Time
}

// fileQueue hands paths to the scan workers. It has two lanes, because a path
// that just changed and a path a sweep found are not equally urgent: a startup
// sweep of a large tree must not sit in front of the file an attacker dropped a
// second ago. Live paths always go first, and one worker takes nothing else.
//
// A path is in at most one place: queued, busy, or waiting for its recheck.
type fileQueue struct {
	mu   sync.Mutex
	work *sync.Cond // something to pop, or closing
	room *sync.Cond // the backlog has space, or closing

	live, backlog []string
	queued        map[string]bool // true once the path has a live entry
	busy          map[string]bool // being scanned, or cooling down after one
	again         map[string]bool // changed while busy

	limit   int
	recheck time.Duration
	closed  bool
	discard bool // closed for good: what is left is not worth scanning

	cooldowns []fileCooldown // appended in deadline order under mu
	coolHead  int
	coolTimer *time.Timer
}

func newFileQueue(limit int, recheck time.Duration) *fileQueue {
	q := &fileQueue{queued: map[string]bool{}, busy: map[string]bool{}, again: map[string]bool{}, limit: limit, recheck: recheck}
	q.work, q.room = sync.NewCond(&q.mu), sync.NewCond(&q.mu)
	return q
}

// push adds a path that just changed. It never blocks, because the watcher's
// reader calls it, and reports false when the lane is full: the event is lost and
// the caller has to sweep. A path already in the backlog is promoted.
func (q *fileQueue) push(p string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return true
	}
	if q.busy[p] {
		q.again[p] = true
		return true
	}
	if q.queued[p] {
		return true
	}
	if len(q.live) >= q.limit {
		return false
	}
	q.addLive(p)
	return true
}

// addLive also promotes: a path still in the backlog gets a live entry as well,
// and pop skips the old one once either has been taken.
func (q *fileQueue) addLive(p string) {
	q.queued[p] = true
	q.live = append(q.live, p)
	q.work.Signal()
}

// pushBacklog adds a path a sweep found, waiting for room: only a sweep calls it,
// on its own goroutine, and a sweep that drops paths has to start again. It
// reports false when the queue is closing.
func (q *fileQueue) pushBacklog(p string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.backlog) >= q.limit && !q.closed {
		q.room.Wait()
	}
	if q.closed {
		return false
	}
	if q.busy[p] {
		// A sweep runs because events were lost, so this path may have changed with
		// nothing left to say so.
		q.again[p] = true
		return true
	}
	if _, ok := q.queued[p]; ok {
		return true
	}
	q.queued[p] = false
	q.backlog = append(q.backlog, p)
	// Broadcast (not Signal): liveOnly workers share q.work and skip backlog,
	// so Signal could wake a liveOnly worker and leave backlog consumers asleep.
	q.work.Broadcast()
	return true
}

// pop waits for a path. liveOnly is the reserved worker, which a sweep can never
// occupy with a run of large files. ok is false when the queue is finished.
func (q *fileQueue) pop(liveOnly bool) (path string, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		if q.closed && q.discard {
			return "", false
		}
		for len(q.live) > 0 {
			p := q.live[0]
			q.live[0] = ""
			q.live = q.live[1:]
			if len(q.live) == 0 {
				q.live = q.live[:0]
			}
			if q.take(p) {
				return p, true
			}
		}
		for !liveOnly && len(q.backlog) > 0 {
			p := q.backlog[0]
			q.backlog[0] = ""
			q.backlog = q.backlog[1:]
			if len(q.backlog) == 0 {
				q.backlog = q.backlog[:0]
			}
			q.room.Signal()
			if q.take(p) {
				return p, true
			}
		}
		if q.closed {
			return "", false
		}
		q.work.Wait()
	}
}

func (q *fileQueue) take(p string) bool {
	if _, ok := q.queued[p]; !ok {
		return false // the other lane got it first
	}
	delete(q.queued, p)
	q.busy[p] = true
	return true
}

// doneNow releases a path immediately without scheduling a cooldown timer, for
// paths that were already unchanged or vanished before scanning.
func (q *fileQueue) doneNow(p string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		delete(q.busy, p)
		return
	}
	q.release(p)
}

// release clears an open queue's busy state under mu and requeues any change.
func (q *fileQueue) release(p string) {
	changed := q.again[p]
	delete(q.busy, p)
	delete(q.again, p)
	if changed {
		q.addLive(p)
	}
}

// done releases a path after its scan, once it has cooled down. Every scan is
// followed by a pause, not only one that a change landed during: pausing only then
// let a file rewritten just after each scan finished run back to back, so anyone
// who can write to /tmp could pin a CPU by timing the writes. A change during the
// pause is scanned when it ends, so it is late, never lost, and a file that changes
// once is scanned at once.
func (q *fileQueue) done(p string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		delete(q.busy, p) // again stays, for reopen
		return
	}
	q.cooldowns = append(q.cooldowns, fileCooldown{path: p, until: time.Now().Add(q.recheck)})
	if len(q.cooldowns)-q.coolHead == 1 {
		q.armCooldownTimer()
	}
}

func (q *fileQueue) armCooldownTimer() {
	delay := time.Until(q.cooldowns[q.coolHead].until)
	if q.coolTimer == nil {
		q.coolTimer = time.AfterFunc(delay, q.releaseCooldowns)
	} else {
		q.coolTimer.Reset(delay)
	}
}

func (q *fileQueue) releaseCooldowns() {
	q.mu.Lock()
	defer q.mu.Unlock()
	// A callback already in flight during finish can only see entries from
	// the new pass after reopen. The deadline check also applies to those.
	now := time.Now()
	for q.coolHead < len(q.cooldowns) {
		entry := q.cooldowns[q.coolHead]
		if now.Before(entry.until) {
			break
		}
		q.release(entry.path)
		q.cooldowns[q.coolHead] = fileCooldown{}
		q.coolHead++
	}
	if q.coolHead >= len(q.cooldowns)-q.coolHead {
		n := copy(q.cooldowns, q.cooldowns[q.coolHead:])
		clear(q.cooldowns[n:])
		q.cooldowns = q.cooldowns[:n]
		q.coolHead = 0
	}
	if len(q.cooldowns) > q.coolHead {
		q.armCooldownTimer()
	}
}

// stopCooldowns runs under mu. Pending changes stay in again for reopen.
func (q *fileQueue) stopCooldowns() {
	if q.coolTimer != nil {
		q.coolTimer.Stop()
	}
	q.cooldowns = nil
	q.coolHead = 0
}

// close ends the queue for good, dropping what is left.
func (q *fileQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed, q.discard = true, true
	q.stopCooldowns()
	q.work.Broadcast()
	q.room.Broadcast()
}

// finish lets the workers empty the queue and then stop. reopen undoes it, for
// the next synchronous pass.
func (q *fileQueue) finish() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	q.stopCooldowns()
	q.work.Broadcast()
	q.room.Broadcast()
}

// reopen runs with no worker alive, so nothing is really being scanned: a pass
// that ended must not leave the next one waiting on a cooldown, and a change that
// arrived during one is due now.
func (q *fileQueue) reopen() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = false
	clear(q.busy)
	for p := range q.again {
		q.addLive(p)
	}
	clear(q.again)
}

func (q *fileQueue) size() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.queued)
}
