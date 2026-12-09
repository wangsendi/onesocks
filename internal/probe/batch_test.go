package probe

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"onesocks/internal/domain"

	"golang.org/x/sync/semaphore"
)

func TestBatchRunsWithinSlotLimitAndStreamsResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const limit = 2
		count := limit + 3
		ids := make([]string, count)
		releases := make(map[string]chan struct{}, count)
		for i := range ids {
			ids[i] = "n_" + string(rune('a'+i))
			releases[ids[i]] = make(chan struct{})
		}
		var calls, active atomic.Int32
		failedID := ids[0]
		checker := func(ctx context.Context, id string) (domain.NodeInfo, error) {
			calls.Add(1)
			if n := active.Add(1); n > limit {
				t.Errorf("active probes = %d, limit = %d", n, limit)
			}
			defer active.Add(-1)
			select {
			case <-ctx.Done():
				return domain.NodeInfo{}, ctx.Err()
			case <-releases[id]:
			}
			if id == failedID {
				return domain.NodeInfo{}, &domain.Error{Code: "not_found", Message: "node removed"}
			}
			return domain.NodeInfo{ID: id}, nil
		}
		slots := semaphore.NewWeighted(limit)
		results := make(chan Result)
		done := make(chan struct{})
		go func() {
			defer close(done)
			Batch(context.Background(), ids, slots, checker, results)
		}()
		synctest.Wait()
		// Only the IDs that fit in the slot limit started; the queue holds the
		// rest without workers.
		if calls.Load() != limit || active.Load() != limit {
			t.Fatalf("calls=%d active=%d", calls.Load(), active.Load())
		}
		close(releases[failedID])
		item := <-results
		if item.ID != failedID || item.Node != nil {
			t.Fatalf("failed item = %+v", item)
		}
		var detail *domain.Error
		if !errors.As(item.Err, &detail) || detail.Code != "not_found" {
			t.Fatalf("failed item error = %v", item.Err)
		}
		synctest.Wait()
		if calls.Load() != int32(limit+1) || active.Load() != limit {
			t.Fatal("failed probe did not free a slot for the queue")
		}
		for id, release := range releases {
			if id != failedID {
				close(release)
			}
		}
		seen := map[string]bool{failedID: true}
		for range count - 1 {
			item := <-results
			if item.Err != nil || item.Node == nil || item.Node.ID != item.ID || seen[item.ID] {
				t.Fatalf("queued item = %+v error=%v", item, item.Err)
			}
			seen[item.ID] = true
		}
		if item, ok := <-results; ok || item.ID != "" {
			t.Fatalf("batch did not close results: %+v %v", item, ok)
		}
		<-done
		if active.Load() != 0 || calls.Load() != int32(count) {
			t.Fatalf("batch completion: calls=%d active=%d", calls.Load(), active.Load())
		}
	})
}

func TestBatchStopsSchedulingWhenContextCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls, active atomic.Int32
		checker := func(ctx context.Context, _ string) (domain.NodeInfo, error) {
			calls.Add(1)
			active.Add(1)
			defer active.Add(-1)
			<-ctx.Done()
			return domain.NodeInfo{}, ctx.Err()
		}
		ids := make([]string, 10000)
		for i := range ids {
			ids[i] = fmt.Sprintf("n_%d", i)
		}
		slots := semaphore.NewWeighted(2)
		results := make(chan Result)
		done := make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			defer close(done)
			Batch(ctx, ids, slots, checker, results)
		}()
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatalf("started %d probes before cancellation", calls.Load())
		}
		cancel()
		<-done
		if item, ok := <-results; ok {
			t.Fatalf("canceled batch emitted a result: %+v", item)
		}
		if calls.Load() != 2 || active.Load() != 0 {
			t.Fatalf("after cancellation: calls=%d active=%d", calls.Load(), active.Load())
		}
	})
}
