package outbound_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttpadaptor"
	"github.com/valyala/fasthttp/fasthttputil"

	"github.com/gmb-lib/go-authbyte/internal/outbound"
	"github.com/gmb-lib/go-authbyte/internal/outbound/outboundtest"
)

const fasthttpWho = "who"

// serveKeepAlive serves handler and answers a client that keeps its one
// connection, so that every request is served on the same *fasthttp.RequestCtx.
func serveKeepAlive(t *testing.T, handler fasthttp.RequestHandler) (*fasthttp.Server, func(path string)) {
	t.Helper()

	ln := fasthttputil.NewInmemoryListener()
	server := &fasthttp.Server{Handler: handler}
	served := make(chan error, 1)
	go func() { served <- server.Serve(ln) }()

	client := &http.Client{Transport: &http.Transport{
		MaxConnsPerHost: 1,
		DialContext:     func(context.Context, string, string) (net.Conn, error) { return ln.Dial() },
	}}
	t.Cleanup(func() {
		client.CloseIdleConnections()
		qt.Check(t, qt.IsNil(server.Shutdown()))
		qt.Check(t, qt.IsNil(<-served))
	})

	return server, func(path string) {
		resp, err := client.Get("http://server" + path)
		qt.Assert(t, qt.IsNil(err))
		_, err = io.Copy(io.Discard, resp.Body)
		qt.Check(t, qt.IsNil(err))
		qt.Check(t, qt.IsNil(resp.Body.Close()))
		qt.Check(t, qt.Equals(resp.StatusCode, http.StatusOK))
	}
}

// adapted runs fn in a net/http handler behind fasthttp's adaptor.
func adapted(fn func(ctx context.Context)) fasthttp.RequestHandler {
	return fasthttpadaptor.NewFastHTTPHandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		fn(r.Context())
	})
}

// A dial's context made from an adapted request's context, or from fasthttp's own
// request, never answers a later request's value on a kept connection.
func TestADialNeverReadsALaterRequestOfFasthttp(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(upstream.Close)

	forms := map[string]func(call func(context.Context)) fasthttp.RequestHandler{
		"adapted": func(call func(context.Context)) fasthttp.RequestHandler {
			return adapted(call)
		},
		"adapted and wrapped": func(call func(context.Context)) fasthttp.RequestHandler {
			return adapted(func(ctx context.Context) {
				cx, cancel := context.WithTimeout(ctx, time.Minute)
				defer cancel()
				call(cx)
			})
		},
		"fasthttp's own": func(call func(context.Context)) fasthttp.RequestHandler {
			return func(ctx *fasthttp.RequestCtx) { call(ctx) }
		},
	}
	for name, form := range forms {
		t.Run(name, func(t *testing.T) {
			d := &outboundtest.Dialled{}
			client := d.Client()

			first := form(func(ctx context.Context) {
				cx, stop := outbound.Context(ctx)
				defer stop()
				req, err := http.NewRequestWithContext(cx, http.MethodGet, upstream.URL, nil)
				qt.Assert(t, qt.IsNil(err))
				resp, err := client.Do(req)
				qt.Assert(t, qt.IsNil(err))
				qt.Check(t, qt.IsNil(resp.Body.Close()))
			})

			var (
				kept  []context.Context
				leaks int
				last  uint64
			)

			_, get := serveKeepAlive(t, func(ctx *fasthttp.RequestCtx) {
				last = ctx.ConnRequestNum()
				if string(ctx.Path()) == "/first" {
					ctx.SetUserValue(fasthttpWho, "first")
					first(ctx)

					return
				}
				ctx.SetUserValue(fasthttpWho, "later")
				for _, c := range kept {
					if v, ok := c.Value(fasthttpWho).(string); ok && strings.HasPrefix(v, "later") {
						leaks++
					}
				}
			})

			for range 5 {
				get("/first")
			}

			kept = append(kept, d.Contexts()...)
			qt.Assert(t, qt.HasLen(kept, 5))

			for range 50 {
				get("/later")
			}

			// The fault shows only where a connection's requests share a context.
			qt.Assert(t, qt.Equals(last, uint64(55)))
			qt.Check(t, qt.Equals(leaks, 0))
		})
	}
}

// A context of fasthttp's that adds no cancellation of its own is still cancelled
// when the server shuts down.
func TestAFasthttpContextEndsWithTheServer(t *testing.T) {
	var out context.Context

	server, get := serveKeepAlive(t, adapted(func(ctx context.Context) {
		out, _ = outbound.Context(ctx)
	}))
	get("/")

	qt.Assert(t, qt.IsNil(out.Err()))
	qt.Assert(t, qt.IsNil(server.Shutdown()))
	qt.Check(t, qt.IsTrue(ended(out)))
	qt.Check(t, qt.ErrorIs(out.Err(), context.Canceled))
}
