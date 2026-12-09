package probe

import (
	"context"
	"sync"
)

// Slots bounds how many probes run at once. It matches *semaphore.Weighted so
// callers can share one limit between batch and single-probe requests.
type Slots interface {
	Acquire(ctx context.Context, weight int64) error
	Release(weight int64)
}

// Batch probes each ID, streaming every finished Result to results as it
// completes and closing results once the last worker is done. Scheduling runs
// independently of whatever consumes results.
func Batch(ctx context.Context, ids []string, slots Slots, checker Checker, results chan<- Result) {
	defer close(results)
	var workers sync.WaitGroup
	defer workers.Wait()
	for _, id := range ids {
		// Acquire before starting a goroutine: queued IDs consume no worker or
		// node lease.
		if err := slots.Acquire(ctx, 1); err != nil {
			return
		}
		workers.Go(func() {
			defer slots.Release(1)
			if ctx.Err() != nil {
				return
			}
			node, err := checker(ctx, id)
			item := Result{ID: id}
			if err == nil {
				item.Node = &node
			} else {
				item.Err = err
			}
			select {
			case results <- item:
			case <-ctx.Done():
			}
		})
	}
}
