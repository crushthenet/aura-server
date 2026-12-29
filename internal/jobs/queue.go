package jobs

import (
	"context"
	"sync"
)

// Coordinator bounds host-wide build concurrency and serializes proxy route updates.
type Coordinator struct {
	buildSem chan struct{}
	routeMu  sync.Mutex
	wg       sync.WaitGroup
}

func NewCoordinator(maxConcurrentBuilds int) *Coordinator {
	if maxConcurrentBuilds <= 0 {
		maxConcurrentBuilds = 1
	}
	return &Coordinator{
		buildSem: make(chan struct{}, maxConcurrentBuilds),
	}
}

// AcquireBuild blocks until a host-wide build slot is available or ctx is cancelled.
func (c *Coordinator) AcquireBuild(ctx context.Context) (func(), error) {
	select {
	case c.buildSem <- struct{}{}:
		return func() { <-c.buildSem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// LockRoutes serializes Caddy route updates across apps.
func (c *Coordinator) LockRoutes() func() {
	c.routeMu.Lock()
	return c.routeMu.Unlock
}

// Go tracks background operation goroutines for graceful daemon shutdown.
func (c *Coordinator) Go(fn func()) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		fn()
	}()
}

// Wait blocks until all tracked background operations finish.
func (c *Coordinator) Wait() {
	c.wg.Wait()
}
