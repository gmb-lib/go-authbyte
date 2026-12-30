package jwks

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A call that panics before its fetch starts leaves no fetch behind for later
// callers to wait on.
func TestKey_APanicBeforeTheFetchLeavesNoneRunning(t *testing.T) {
	t.Parallel()

	ks := newKeySet(t, "kid-1")
	c := New(ks.server(t).URL, time.Hour)

	func() {
		defer func() {
			if recover() == nil {
				t.Error("a nil context was taken")
			}
		}()

		var none context.Context

		_, _ = c.Key(none, "kid-1")
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := c.Key(ctx, "kid-1"); err != nil {
		t.Fatalf("the next caller: %v", err)
	}
}

type panicsOnce struct{ done atomic.Bool }

func (p *panicsOnce) RoundTrip(r *http.Request) (*http.Response, error) {
	if p.done.CompareAndSwap(false, true) {
		time.Sleep(50 * time.Millisecond)
		panic("the transport broke")
	}

	return http.DefaultTransport.RoundTrip(r)
}

// A transport that panics fails the fetch for everyone waiting on it, and the
// next fetch works.
func TestKey_ATransportThatPanicsFailsThatFetchOnly(t *testing.T) {
	t.Parallel()

	ks := newKeySet(t, "kid-1")
	c := New(ks.server(t).URL, time.Hour,
		WithHTTPClient(&http.Client{Transport: &panicsOnce{}}), WithMinRefreshInterval(0))

	var wg sync.WaitGroup

	first := make(chan error, 5)

	for range 5 {
		wg.Go(func() {
			_, err := c.Key(context.Background(), "kid-1")
			first <- err
		})
	}

	wg.Wait()
	close(first)

	failed := 0

	for err := range first {
		if errors.Is(err, ErrKeySetUnavailable) {
			failed++
		} else if err != nil {
			t.Errorf("a waiter: %v", err)
		}
	}

	if failed == 0 {
		t.Error("no caller was told of the failed fetch")
	}

	if _, err := c.Key(context.Background(), "kid-1"); err != nil {
		t.Fatalf("the next fetch: %v", err)
	}
}

// A key already cached is answered while a fetch for another one hangs.
func TestKey_ACachedKeyIsAnsweredWhileAFetchHangs(t *testing.T) {
	t.Parallel()

	ks := newHeldKeys(t)
	c := New(ks.srv.URL, time.Hour, WithMinRefreshInterval(0))
	c.keys["kid-0"] = "a key"
	c.fetchedAt = time.Now()

	other := make(chan struct{})

	go func() {
		defer close(other)

		_, _ = c.Key(context.Background(), "another")
	}()

	<-ks.asked

	got := make(chan error, 1)

	go func() {
		_, err := c.Key(context.Background(), "kid-0")
		got <- err
	}()

	select {
	case err := <-got:
		if err != nil {
			t.Errorf("the cached key: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("the cached key waits for the fetch")
	}

	ks.release()
	<-other
}
