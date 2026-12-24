package jwks

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// While a failed fetch waits to be tried again, no key id is known to be
// unpublished: the answer is the outage's, not an unknown key's.
func TestKey_AHeldRefreshAfterAFailureIsNotAnUnknownKey(t *testing.T) {
	t.Parallel()

	ks := newKeySet(t, "kid-1")
	srv := ks.server(t)

	now := time.Unix(1_700_000_000, 0)
	c := New(srv.URL, time.Hour, WithMinRefreshInterval(30*time.Second))
	c.now = func() time.Time { return now }

	key := func(kid string) error {
		_, err := c.Key(context.Background(), kid)

		return err
	}

	if err := key("kid-1"); err != nil {
		t.Fatalf("warm the cache: %v", err)
	}

	ks.mu.Lock()
	ks.fails = true
	ks.mu.Unlock()

	now = now.Add(31 * time.Second)

	for _, when := range []string{"the failing fetch", "the wait before the next"} {
		if err := key("kid-2"); !errors.Is(err, ErrKeySetUnavailable) || errors.Is(err, ErrUnknownKey) {
			t.Fatalf("%s must not read as an unknown key, got %v", when, err)
		}

		now = now.Add(5 * time.Second)
	}

	// A key already cached is still answered.
	if err := key("kid-1"); err != nil {
		t.Fatalf("cached key during the outage: %v", err)
	}

	ks.mu.Lock()
	ks.fails = false
	ks.mu.Unlock()

	// Once a fetch works again, an unpublished key is unknown again, at once and
	// while the next fetch waits.
	now = now.Add(31 * time.Second)

	for _, when := range []string{"the fetch that worked", "the wait after it"} {
		if err := key("kid-2"); !errors.Is(err, ErrUnknownKey) || errors.Is(err, ErrKeySetUnavailable) {
			t.Fatalf("%s: want ErrUnknownKey, got %v", when, err)
		}
	}
}

// A request that waited on the lock while the failing fetch ran is told what the
// one that ran it is told.
func TestKey_AWaiterOnAFailingFetchIsToldTheSame(t *testing.T) {
	t.Parallel()

	ks := newKeySet(t, "kid-1")
	ks.fails = true
	srv := ks.server(t)

	c := New(srv.URL, time.Hour)

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)

		go func() {
			defer wg.Done()

			if _, err := c.Key(context.Background(), "kid-1"); !errors.Is(err, ErrKeySetUnavailable) {
				t.Errorf("want ErrKeySetUnavailable, got %v", err)
			}
		}()
	}

	wg.Wait()

	if got := ks.hits.Load(); got != 1 {
		t.Fatalf("expected 1 attempt, got %d", got)
	}
}

// A fetch one caller cut short holds the next one back too. The others are told
// the set could not be refreshed, and not that the cancellation was theirs.
func TestKey_AFetchCutShortIsNotAnUnknownKeyForTheNextCaller(t *testing.T) {
	t.Parallel()

	ks := newKeySet(t, "kid-1")
	srv := ks.server(t)

	c := New(srv.URL, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := c.Key(ctx, "kid-1"); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrKeySetUnavailable) {
		t.Fatalf("the caller that cancelled: got %v", err)
	}

	_, err := c.Key(context.Background(), "kid-1")
	if !errors.Is(err, ErrKeySetUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, ErrUnknownKey) {
		t.Fatalf("the next caller: got %v", err)
	}
}
