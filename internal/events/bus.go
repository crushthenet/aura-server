package events

import (
	"context"
	"sync"

	"github.com/crushthenet/aura-server/internal/state"
)

// Bus persists events to SQLite (durable outbox) and fans them out to live SSE subscribers.
type Bus struct {
	store *state.Store
	mu    sync.RWMutex
	subs  map[chan state.Event]struct{}
}

func NewBus(store *state.Store) *Bus {
	return &Bus{
		store: store,
		subs:  make(map[chan state.Event]struct{}),
	}
}

func (b *Bus) Emit(ctx context.Context, ev state.Event) (state.Event, error) {
	saved, err := b.store.InsertEvent(ctx, ev)
	if err != nil {
		return state.Event{}, err
	}

	b.mu.RLock()
	for ch := range b.subs {
		select {
		case ch <- saved:
		default:
			// Slow subscriber; can catch up via Last-Event-ID replay.
		}
	}
	b.mu.RUnlock()

	return saved, nil
}

func (b *Bus) Subscribe() (<-chan state.Event, func()) {
	ch := make(chan state.Event, 64)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()

	unsub := func() {
		b.mu.Lock()
		if _, ok := b.subs[ch]; ok {
			delete(b.subs, ch)
			close(ch)
		}
		b.mu.Unlock()
	}
	return ch, unsub
}

func (b *Bus) ListAfter(ctx context.Context, afterID int64, limit int) ([]state.Event, error) {
	return b.store.ListEventsAfter(ctx, afterID, limit)
}
