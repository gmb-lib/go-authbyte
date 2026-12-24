// Package outboundtest reads the context of a net/http dial late, the way a dial
// left behind by the transport does, and reports a request context's value
// showing through it.
package outboundtest

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
)

// who is the request value every test request sets to its own name.
const who = "outboundtest.who"

// Dialled is an HTTP transport's record of the contexts it was given to dial
// with. It dials for every request, as connections are not kept.
type Dialled struct {
	mu     sync.Mutex
	ctxs   []context.Context
	onDial func(context.Context)
}

// Client answers a client whose dials are recorded in d.
func (d *Dialled) Client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d.mu.Lock()
			d.ctxs = append(d.ctxs, ctx)
			onDial := d.onDial
			d.mu.Unlock()

			if onDial != nil {
				onDial(ctx)
			}

			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}}
}

// Contexts answers the contexts the dials so far were given.
func (d *Dialled) Contexts() []context.Context {
	d.mu.Lock()
	defer d.mu.Unlock()

	return append([]context.Context(nil), d.ctxs...)
}

// Forms are the two ways a handler hands its request context to a call: as it
// is, and wrapped. The wrapper is a cancellable one, which leaves the request
// context to be reused by a later request.
var Forms = map[string]func(*azugo.Context) (context.Context, context.CancelFunc){
	"request": func(ctx *azugo.Context) (context.Context, context.CancelFunc) {
		return ctx, func() {}
	},
	"wrapped": func(ctx *azugo.Context) (context.Context, context.CancelFunc) {
		return context.WithCancel(ctx)
	},
}

func start(t *testing.T) *azugo.TestApp {
	t.Helper()

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	return app
}

func get(t *testing.T, app *azugo.TestApp, path string) {
	resp, err := app.TestClient().Get(path)
	if err != nil {
		t.Error(err)

		return
	}
	if code := resp.StatusCode(); code != fasthttp.StatusNoContent {
		t.Errorf("%s answered %d", path, code)
	}
	fasthttp.ReleaseResponse(resp)
}

// LaterRequests makes call, which must send through d's client, in a few
// requests, then serves 50 later requests and fails if any context d was given
// answers a later request's value.
func LaterRequests(t *testing.T, d *Dialled, call func(ctx *azugo.Context) error) {
	t.Helper()

	app := start(t)

	app.Get("/first", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue(who, "first")
		if err := call(ctx); err != nil {
			t.Error(err)
		}
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	var kept []context.Context
	leaks := 0

	app.Get("/later", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue(who, "later")
		for _, c := range kept {
			if v, ok := c.Value(who).(string); ok && strings.HasPrefix(v, "later") {
				leaks++
			}
		}
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	// Several first requests, as a pool may not hand back any one context.
	for range 5 {
		get(t, app, "/first")
	}

	kept = d.Contexts()
	if len(kept) == 0 {
		t.Fatal("the call dialled nothing through the recording client")
	}

	for range 50 {
		get(t, app, "/later")
	}

	if leaks != 0 {
		t.Errorf("a dial's context answered a later request's value %d times", leaks)
	}
}

// ConcurrentLateReads makes call in 200 requests, eight at a time, and reads
// every dial's context on past the end of its request. A context must go on
// answering the value of the request that dialled, or none.
func ConcurrentLateReads(t *testing.T, d *Dialled, call func(ctx *azugo.Context) error) {
	t.Helper()

	const workers, each = 8, 25

	app := start(t)

	var readers sync.WaitGroup

	d.mu.Lock()
	d.onDial = func(dial context.Context) {
		own := dial.Value(who)
		readers.Add(1)
		go func() {
			defer readers.Done()
			for range 50 {
				if v := dial.Value(who); v != nil && v != own {
					t.Errorf("a dial of %v's request read %v", own, v)

					return
				}
				time.Sleep(20 * time.Microsecond)
			}
		}()
	}
	d.mu.Unlock()

	var (
		mu   sync.Mutex
		next int
	)

	app.Get("/x", func(ctx *azugo.Context) {
		mu.Lock()
		next++
		n := next
		mu.Unlock()

		ctx.Context().SetUserValue(who, fmt.Sprintf("request-%d", n))
		if err := call(ctx); err != nil {
			t.Error(err)
		}
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	var clients sync.WaitGroup
	for range workers {
		clients.Add(1)
		go func() {
			defer clients.Done()
			for range each {
				get(t, app, "/x")
			}
		}()
	}
	clients.Wait()
	readers.Wait()
}
