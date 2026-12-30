package jwks

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-platform-kit/propagation"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/trace"
)

// heldKeys is a key set whose answer waits until it is released, or until the
// one asking leaves.
type heldKeys struct {
	srv     *httptest.Server
	asked   chan struct{}
	release func()
	hits    atomic.Int32
	left    atomic.Int32
}

func newHeldKeys(t *testing.T) *heldKeys {
	t.Helper()

	release := make(chan struct{})
	h := &heldKeys{asked: make(chan struct{}, 16), release: sync.OnceFunc(func() { close(release) })}
	pub := newPub(t)

	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		h.asked <- struct{}{}

		select {
		case <-release:
		case <-r.Context().Done():
			h.left.Add(1)

			return
		// A client with no limit is answered in the end, so a test fails
		// instead of waiting for ever.
		case <-time.After(3 * time.Second):
		}

		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{{KeyID: "kid-1", Key: pub, Algorithm: "ES256", Use: "sig"}},
		})
	}))
	t.Cleanup(h.srv.Close)
	t.Cleanup(h.release)

	return h
}

// The caller that started a fetch goes away: it is told at once, and the fetch
// goes on for the others and for the cache.
func TestKey_AFetchOutlivesTheCallerThatStartedIt(t *testing.T) {
	t.Parallel()

	ks := newHeldKeys(t)
	c := New(ks.srv.URL, time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)

	go func() {
		_, err := c.Key(ctx, "kid-1")
		first <- err
	}()

	<-ks.asked
	cancel()

	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrKeySetUnavailable) || errors.Is(err, ErrUnknownKey) {
			t.Errorf("the caller that left: got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the caller that left is still waiting")
	}

	next := make(chan error, 1)

	go func() {
		_, err := c.Key(context.Background(), "kid-1")
		next <- err
	}()

	ks.release()

	if err := <-next; err != nil {
		t.Errorf("the next caller: %v", err)
	}

	if ks.hits.Load() != 1 || ks.left.Load() != 0 {
		t.Errorf("fetches %d, given up %d; want 1 and 0", ks.hits.Load(), ks.left.Load())
	}
}

// A caller's own deadline ends its wait, and not the fetch.
func TestKey_ACallersDeadlineEndsItsWaitOnly(t *testing.T) {
	t.Parallel()

	ks := newHeldKeys(t)
	c := New(ks.srv.URL, time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	began := time.Now()

	if _, err := c.Key(ctx, "kid-1"); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrKeySetUnavailable) {
		t.Errorf("got %v", err)
	}

	if took := time.Since(began); took > time.Second {
		t.Errorf("took %s", took)
	}

	ks.release()

	if _, err := c.Key(context.Background(), "kid-1"); err != nil {
		t.Errorf("the next caller: %v", err)
	}
}

// The fetch has its own limit, also with an HTTP client that has none.
func TestKey_AFetchEndsAtItsOwnLimit(t *testing.T) {
	t.Parallel()

	ks := newHeldKeys(t)
	c := New(ks.srv.URL, time.Hour, WithHTTPClient(&http.Client{}))

	if c.fetchTimeout != 10*time.Second {
		t.Errorf("the limit is %s", c.fetchTimeout)
	}

	c.fetchTimeout = 150 * time.Millisecond

	began := time.Now()

	_, err := c.Key(context.Background(), "kid-1")
	if !errors.Is(err, ErrKeySetUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}

	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("took %s", took)
	}

	// The next fetch waits, as after any failure.
	if _, err := c.Key(context.Background(), "kid-1"); !errors.Is(err, ErrKeySetUnavailable) {
		t.Errorf("while waiting: got %v", err)
	}

	for end := time.Now().Add(time.Second); ks.left.Load() == 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}

	if ks.hits.Load() != 1 || ks.left.Load() != 1 {
		t.Errorf("fetches %d, given up %d; want 1 and 1", ks.hits.Load(), ks.left.Load())
	}
}

type contextKeeper struct{ got chan context.Context }

func (k contextKeeper) RoundTrip(r *http.Request) (*http.Response, error) {
	k.got <- r.Context()

	return http.DefaultTransport.RoundTrip(r)
}

// The fetch is not the caller's to cancel, but it still belongs to the caller's
// trace and carries its correlation id, from a request's context too.
func TestKey_TheFetchKeepsTheTraceOfItsCaller(t *testing.T) {
	t.Parallel()

	ks := newHeldKeys(t)
	ks.release()

	keeper := contextKeeper{got: make(chan context.Context, 1)}
	c := New(ks.srv.URL, time.Hour, WithHTTPClient(&http.Client{Transport: keeper}))

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	traceID := trace.TraceID{9}

	app.Get("/x", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue(propagation.RequestValueName(), "corr-1")

		traced := trace.ContextWithSpanContext(ctx, trace.NewSpanContext(trace.SpanContextConfig{
			TraceID: traceID, SpanID: trace.SpanID{1}, TraceFlags: trace.FlagsSampled,
		}))

		if _, err := c.Key(traced, "kid-1"); err != nil {
			t.Error(err)
		}

		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	resp, err := app.TestClient().Get("/x")
	if err != nil {
		t.Fatal(err)
	}
	fasthttp.ReleaseResponse(resp)

	got := <-keeper.got

	if id := trace.SpanContextFromContext(got).TraceID(); id != traceID {
		t.Errorf("trace %s", id)
	}

	if cid := propagation.CorrelationID(got); cid != "corr-1" {
		t.Errorf("correlation id %q", cid)
	}
}
