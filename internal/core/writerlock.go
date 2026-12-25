package core

import (
	"context"
	"sync"
)

// writerLock is a mutex whose waiters can give up: a write queued behind a
// long one leaves the queue when its request is cancelled, rather than
// waiting for its turn to find that out. The zero value is unlocked.
type writerLock struct {
	once sync.Once
	ch   chan struct{} // holds a token while locked
}

func (l *writerLock) c() chan struct{} {
	l.once.Do(func() { l.ch = make(chan struct{}, 1) })
	return l.ch
}

// LockContext locks l, or returns ctx's error if ctx is done first.
func (l *writerLock) LockContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case l.c() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Lock locks l.
func (l *writerLock) Lock() { l.c() <- struct{}{} }

// TryLock locks l if it is unlocked, and reports whether it did.
func (l *writerLock) TryLock() bool {
	select {
	case l.c() <- struct{}{}:
		return true
	default:
		return false
	}
}

// Unlock unlocks l, which must be locked.
func (l *writerLock) Unlock() {
	select {
	case <-l.c():
	default:
		panic("core: unlock of an unlocked writer lock")
	}
}
