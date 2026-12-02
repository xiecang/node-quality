package nodequality

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBudgetDynamicConcurrencyRace(t *testing.T) {
	b := NewBudget(0, 2)
	if got := b.TargetNodeConcurrency(); got != 2 {
		t.Fatalf("TargetNodeConcurrency=%d want 2", got)
	}

	// Acquire 2 slots (fast path: waited == false) -> 3rd blocks until SetNodeConcurrency increases limit to 3 (waited == true).
	if _, waited, err := b.acquireSlot(t.Context()); err != nil || waited {
		t.Fatalf("slot 1: waited=%v err=%v", waited, err)
	}
	if _, waited, err := b.acquireSlot(t.Context()); err != nil || waited {
		t.Fatalf("slot 2: waited=%v err=%v", waited, err)
	}
	thirdAcquired := make(chan bool, 1)
	go func() {
		if _, waited, err := b.acquireSlot(t.Context()); err == nil {
			thirdAcquired <- waited
		}
	}()
	select {
	case <-thirdAcquired:
		t.Fatal("3rd slot acquired while limit=2")
	case <-time.After(30 * time.Millisecond):
	}

	// Dynamic scale-up to 3 wakes the queued waiter immediately.
	if got := b.SetNodeConcurrency(3); got != 3 {
		t.Fatalf("SetNodeConcurrency(3)=%d", got)
	}
	select {
	case waited := <-thirdAcquired:
		if !waited {
			t.Fatal("queued waiter reported waited=false")
		}
	case <-time.After(time.Second):
		t.Fatal("SetNodeConcurrency(3) did not wake blocked acquirer")
	}

	// Dynamic scale-down to 1 while 3 slots are active must keep NodeConcurrency >= ActiveNodes
	// so worker telemetry invariants never fail during drain.
	if got := b.SetNodeConcurrency(1); got != 1 {
		t.Fatalf("SetNodeConcurrency(1)=%d", got)
	}
	stats := b.Stats()
	if stats.ActiveNodes != 3 {
		t.Fatalf("ActiveNodes=%d want 3", stats.ActiveNodes)
	}
	if stats.NodeConcurrency < stats.ActiveNodes {
		t.Fatalf("NodeConcurrency (%d) < ActiveNodes (%d)", stats.NodeConcurrency, stats.ActiveNodes)
	}

	// Cancelled waiter must not leak a slot.
	cancelCtx, cancel := context.WithCancel(t.Context())
	waitErr := make(chan error, 1)
	go func() {
		_, _, err := b.acquireSlot(cancelCtx)
		waitErr <- err
	}()
	time.Sleep(15 * time.Millisecond)
	cancel()
	if err := <-waitErr; err == nil {
		t.Fatal("cancelled waiter unexpectedly acquired slot")
	}

	b.releaseSlot()
	b.releaseSlot()
	b.releaseSlot()
	if stats := b.Stats(); stats.ActiveNodes != 0 || stats.NodeConcurrency != 1 {
		t.Fatalf("after releasing all slots: %+v", stats)
	}

	// Concurrent stress test under -race with continuous limit mutations and cancellations.
	var wg sync.WaitGroup
	var completed atomic.Int64
	stop := make(chan struct{})
	wg.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				b.SetNodeConcurrency(1 + (i % 8))
				st := b.Stats()
				if st.ActiveNodes < 0 || st.ActiveNodes > st.NodeConcurrency {
					t.Errorf("invalid stats invariant: %+v", st)
				}
				time.Sleep(time.Millisecond)
			}
		}
	})
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			for range 25 {
				ctx, c := context.WithTimeout(t.Context(), 5*time.Millisecond)
				_, _, err := b.acquireSlot(ctx)
				c()
				if err == nil {
					completed.Add(1)
					time.Sleep(time.Millisecond)
					b.releaseSlot()
				}
			}
		})
	}
	workers.Wait()
	close(stop)
	wg.Wait()
	if completed.Load() == 0 {
		t.Fatal("no slots completed in stress test")
	}
	if st := b.Stats(); st.ActiveNodes != 0 {
		t.Fatalf("slot leak after stress test: active=%d", st.ActiveNodes)
	}
}
