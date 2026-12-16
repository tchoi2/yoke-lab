package orchestrator

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalWorkspaceLockPrunesWhenIdleAndSerializesContenders(t *testing.T) {
	o := &Orchestrator{
		localWorkspaceLocks: make(map[string]*refCountedMutex),
	}

	// 1. Single acquire/release prunes entry and double-unlock is idempotent.
	unlock := o.LockLocalWorkspace("ws_single")
	o.mu.Lock()
	if got := len(o.localWorkspaceLocks); got != 1 {
		o.mu.Unlock()
		t.Fatalf("while held: len(localWorkspaceLocks)=%d, want 1", got)
	}
	if refs := o.localWorkspaceLocks["ws_single"].refs; refs != 1 {
		o.mu.Unlock()
		t.Fatalf("while held: refs=%d, want 1", refs)
	}
	o.mu.Unlock()

	unlock()
	unlock() // idempotent second call must not panic or corrupt refs

	o.mu.Lock()
	if got := len(o.localWorkspaceLocks); got != 0 {
		o.mu.Unlock()
		t.Fatalf("after release: len(localWorkspaceLocks)=%d, want 0", got)
	}
	o.mu.Unlock()

	// 2. Contender waits on the same entry; entry stays in map until last contender releases.
	unlock1 := o.LockLocalWorkspace("ws_contend")
	secondEntered := make(chan struct{})
	secondRelease := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		u2 := o.LockLocalWorkspace("ws_contend")
		close(secondEntered)
		<-secondRelease
		u2()
	}()

	// Wait until goroutine 2 has incremented refs under o.mu and is blocked on entry.mu.
	deadline := time.Now().Add(2 * time.Second)
	for {
		o.mu.Lock()
		entry := o.localWorkspaceLocks["ws_contend"]
		refs := 0
		if entry != nil {
			refs = entry.refs
		}
		o.mu.Unlock()
		if refs == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for contender to register refs=2, got %d", refs)
		}
		time.Sleep(time.Millisecond)
	}

	// Releasing holder 1 must NOT delete the entry because contender 2 is still referencing it.
	unlock1()
	<-secondEntered
	o.mu.Lock()
	if entry := o.localWorkspaceLocks["ws_contend"]; entry == nil {
		o.mu.Unlock()
		t.Fatalf("entry deleted while contender 2 still holds lock")
	}
	o.mu.Unlock()

	// Releasing contender 2 (the last holder) must prune the entry completely.
	close(secondRelease)
	<-secondDone
	o.mu.Lock()
	if got := len(o.localWorkspaceLocks); got != 0 {
		o.mu.Unlock()
		t.Fatalf("after last contender release: len(localWorkspaceLocks)=%d, want 0", got)
	}
	o.mu.Unlock()

	// 3. Heavy concurrent contention on one wsID + many distinct wsIDs: strict mutual exclusion and full pruning.
	const workers = 16
	const iters = 25
	var inCritical atomic.Int32
	var overlapDetected atomic.Bool
	var wg sync.WaitGroup
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if err := o.WithLocalWorkspaceLock("ws_hot", func() error {
					if inCritical.Add(1) != 1 {
						overlapDetected.Store(true)
					}
					time.Sleep(50 * time.Microsecond)
					inCritical.Add(-1)
					return nil
				}); err != nil {
					t.Errorf("WithLocalWorkspaceLock err: %v", err)
				}
				u := o.LockLocalWorkspace("ws_ephemeral_" + string(rune('a'+id)))
				u()
			}
		}(g)
	}
	wg.Wait()

	if overlapDetected.Load() {
		t.Fatalf("mutual exclusion violated across concurrent contenders on ws_hot")
	}
	o.mu.Lock()
	if got := len(o.localWorkspaceLocks); got != 0 {
		o.mu.Unlock()
		t.Fatalf("after heavy contention: len(localWorkspaceLocks)=%d, want 0", got)
	}
	o.mu.Unlock()
}
