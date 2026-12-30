package authclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"azugo.io/azugo"
	corehttp "azugo.io/core/http"
	"github.com/gmb-lib/go-platform-kit/propagation"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel/trace"
)

// hangFor is how long a test server holds a call that must be ended by the
// client. A client with no limit of its own gets its answer after this long, so
// a test fails instead of waiting for ever.
const hangFor = 3 * time.Second

// limitedServer serves a token after tokenWait and every other path with
// resource. given counts the calls the client gave up on.
func limitedServer(t *testing.T, tokenWait time.Duration, resource http.HandlerFunc) (srv *httptest.Server, given *atomic.Int32) {
	t.Helper()

	given = &atomic.Int32{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read whole, or the server does not see the client leave.
		_, _ = io.Copy(io.Discard, r.Body)

		if r.URL.Path == "/token" {
			if !pause(r, tokenWait) {
				given.Add(1)

				return
			}

			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})

			return
		}

		resource(w, r)

		if r.Context().Err() != nil {
			given.Add(1)
		}
	}))
	t.Cleanup(srv.Close)

	return srv, given
}

// pause waits for d and reports false when the client left first.
func pause(r *http.Request, d time.Duration) bool {
	select {
	case <-time.After(d):
		return true
	case <-r.Context().Done():
		return false
	}
}

func hung(_ http.ResponseWriter, r *http.Request) { pause(r, hangFor) }

// served runs call with the context of a request a test application serves.
func served(t *testing.T, app *azugo.TestApp, call func(ctx *azugo.Context)) {
	t.Helper()

	app.Get("/x", func(ctx *azugo.Context) {
		call(ctx)
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	resp, err := app.TestClient().Get("/x")
	qt.Assert(t, qt.IsNil(err))
	fasthttp.ReleaseResponse(resp)
}

func startApp(t *testing.T) *azugo.TestApp {
	t.Helper()

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	return app
}

// jsonCalls are the four calls that go through the framework's client.
func jsonCalls(c *Client, url string) map[string]func(ctx *azugo.Context, out any) error {
	return map[string]func(ctx *azugo.Context, out any) error{
		"GetJSON": func(ctx *azugo.Context, out any) error {
			return c.GetJSON(ctx, "svc:api", "read", url, out)
		},
		"PostJSON": func(ctx *azugo.Context, out any) error {
			return c.PostJSON(ctx, "svc:api", "read", url, map[string]int{"a": 1}, out)
		},
		"GetJSONOnBehalf": func(ctx *azugo.Context, out any) error {
			return c.GetJSONOnBehalf(ctx, "svc:api", "read", "a-person", "a-token", url, out)
		},
		"PostJSONOnBehalf": func(ctx *azugo.Context, out any) error {
			return c.PostJSONOnBehalf(ctx, "svc:api", "read", "a-person", "a-token", url, map[string]int{"a": 1}, out)
		},
	}
}

func requireTimeLimit(t *testing.T, err error, took time.Duration) {
	t.Helper()

	qt.Check(t, qt.IsTrue(errors.Is(err, context.DeadlineExceeded)), qt.Commentf("after %s: %v", took, err))
	qt.Check(t, qt.IsTrue(took < hangFor-time.Second), qt.Commentf("took %s", took))

	var refused *Error
	qt.Check(t, qt.IsFalse(errors.As(err, &refused)), qt.Commentf("a time limit is not an answer"))
}

func TestTheCallCeilingIsFifteenSeconds(t *testing.T) {
	c := newTestClient(t, "http://issuer.invalid")

	qt.Check(t, qt.Equals(c.callTimeout, 15*time.Second))
}

// A service that takes the call and never answers ends it at the client's
// ceiling, and the connection is given up with it.
func TestTheJSONCallsEndAtTheCeilingWhenNothingAnswers(t *testing.T) {
	srv, given := limitedServer(t, 0, hung)
	c := newTestClient(t, srv.URL)
	c.callTimeout = 200 * time.Millisecond

	for name, call := range jsonCalls(c, srv.URL+"/x") {
		t.Run(name, func(t *testing.T) {
			before := given.Load()

			served(t, startApp(t), func(ctx *azugo.Context) {
				began := time.Now()
				err := call(ctx, nil)
				requireTimeLimit(t, err, time.Since(began))
			})

			deadline := time.Now().Add(time.Second)
			for given.Load() == before && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			qt.Check(t, qt.Equals(given.Load(), before+1), qt.Commentf("the connection is closed"))
		})
	}
}

// An answer that keeps coming a byte at a time is ended at the ceiling too, with
// an error and never with the part that came.
func TestTheCeilingEndsAnAnswerThatTrickles(t *testing.T) {
	trickle := func(length string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if length != "" {
				w.Header().Set("Content-Length", length)
			}

			w.WriteHeader(http.StatusOK)

			for range int(hangFor / (20 * time.Millisecond)) {
				if _, err := w.Write([]byte(" ")); err != nil {
					return
				}

				w.(http.Flusher).Flush()

				if !pause(r, 20*time.Millisecond) {
					return
				}
			}

			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}

	for name, tc := range map[string]struct {
		length string
		stream bool
	}{
		"declared length": {length: "100000"},
		"chunked":         {},
		"streamed body":   {stream: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := limitedServer(t, 0, trickle(tc.length))
			c := newTestClient(t, srv.URL)
			c.callTimeout = 200 * time.Millisecond
			app := startApp(t)

			if tc.stream {
				app.AddHTTPClientOption(corehttp.StreamResponse(true))
			}

			served(t, app, func(ctx *azugo.Context) {
				var out map[string]any

				began := time.Now()
				err := c.GetJSON(ctx, "svc:api", "read", srv.URL+"/x", &out)
				requireTimeLimit(t, err, time.Since(began))
				qt.Check(t, qt.HasLen(out, 0))
			})
		})
	}
}

// The ceiling is one for the whole call: the token, the challenged request and
// the repeated one share it, so parts that would each fit do not add up.
func TestTheCeilingCoversTheTokenAndBothAttempts(t *testing.T) {
	const part = 150 * time.Millisecond

	t.Run("the token never comes", func(t *testing.T) {
		srv, _ := limitedServer(t, hangFor, hung)
		c := newTestClient(t, srv.URL)
		c.callTimeout = 200 * time.Millisecond

		for name, call := range jsonCalls(c, srv.URL+"/x") {
			served(t, startApp(t), func(ctx *azugo.Context) {
				began := time.Now()
				err := call(ctx, nil)
				qt.Check(t, qt.IsNotNil(err), qt.Commentf("%s", name))
				requireTimeLimit(t, err, time.Since(began))
			})
		}
	})

	t.Run("token and answer", func(t *testing.T) {
		srv, _ := limitedServer(t, part, func(w http.ResponseWriter, r *http.Request) {
			pause(r, part)
		})
		c := newTestClient(t, srv.URL)
		c.callTimeout = part + part/2

		served(t, startApp(t), func(ctx *azugo.Context) {
			began := time.Now()
			err := c.GetJSON(ctx, "svc:api", "read", srv.URL+"/x", nil)
			requireTimeLimit(t, err, time.Since(began))
		})
	})

	t.Run("challenge and answer", func(t *testing.T) {
		var asked atomic.Int32

		srv, _ := limitedServer(t, 0, func(w http.ResponseWriter, r *http.Request) {
			if !pause(r, part) {
				return
			}

			if asked.Add(1) == 1 {
				w.Header().Set(headerDPoPNonce, "n-1")
				w.WriteHeader(http.StatusUnauthorized)
			}
		})
		c := newTestClient(t, srv.URL)
		c.callTimeout = part + part/2

		served(t, startApp(t), func(ctx *azugo.Context) {
			began := time.Now()
			err := c.GetJSON(ctx, "svc:api", "read", srv.URL+"/x", nil)
			requireTimeLimit(t, err, time.Since(began))
		})

		qt.Check(t, qt.Equals(asked.Load(), int32(1)), qt.Commentf("the challenge was answered in time"))
	})
}

// A deadline of the caller's that ends sooner still ends the call.
func TestACallersEarlierDeadlineStillWins(t *testing.T) {
	srv, _ := limitedServer(t, 0, hung)
	c := newTestClient(t, srv.URL)
	c.callTimeout = time.Minute

	served(t, startApp(t), func(ctx *azugo.Context) {
		bounded, cancel := context.WithTimeout(ctx.Context(), 150*time.Millisecond)
		defer cancel()

		ctx.SetContext(bounded)

		began := time.Now()
		err := c.GetJSON(ctx, "svc:api", "read", srv.URL+"/x", nil)
		requireTimeLimit(t, err, time.Since(began))
	})
}

// An answer in time is read whole, a large one among them, and the framework's
// client, which the whole application shares, is left as it was.
func TestAnAnswerInTimeIsReadWhole(t *testing.T) {
	large := strings.Repeat("a", 8<<20)

	var correlation atomic.Value

	srv, _ := limitedServer(t, 0, func(w http.ResponseWriter, r *http.Request) {
		correlation.Store(r.Header.Get(propagation.HeaderCorrelationID))
		pause(r, 100*time.Millisecond)

		if r.URL.Path == "/slow" {
			pause(r, 500*time.Millisecond)
		}

		_ = json.NewEncoder(w).Encode(map[string]string{"v": large})
	})

	for _, stream := range []bool{false, true} {
		c := newTestClient(t, srv.URL)
		// Far more than it needs, on a loaded machine with the race detector too.
		c.callTimeout = 30 * time.Second

		for name, call := range jsonCalls(c, srv.URL+"/x") {
			app := startApp(t)
			if stream {
				app.AddHTTPClientOption(corehttp.StreamResponse(true))
			}

			served(t, app, func(ctx *azugo.Context) {
				ctx.Context().SetUserValue(propagation.RequestValueName(), "corr-1")

				var out map[string]string

				qt.Check(t, qt.IsNil(call(ctx, &out)), qt.Commentf("%s stream=%v", name, stream))
				qt.Check(t, qt.IsTrue(bytes.Equal([]byte(out["v"]), []byte(large))))
				qt.Check(t, qt.Equals(correlation.Load(), any("corr-1")))
			})
		}

		// The next call on the shared client has no limit from this one.
		c.callTimeout = 50 * time.Millisecond

		served(t, startApp(t), func(ctx *azugo.Context) {
			qt.Check(t, qt.IsNotNil(c.GetJSON(ctx, "svc:api", "read", srv.URL+"/slow", nil)))

			_, err := ctx.HTTPClient().Get(srv.URL + "/slow")
			qt.Check(t, qt.IsNil(err))
		})
	}
}

// The call is still seen by what instruments the framework's client, with the
// request it belongs to and the trace the request carries.
func TestTheBoundedCallKeepsItsRequestAndTrace(t *testing.T) {
	srv, _ := limitedServer(t, 0, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	})
	c := newTestClient(t, srv.URL)
	app := startApp(t)

	var (
		seen    atomic.Int32
		own     atomic.Pointer[azugo.Context]
		traceID = trace.TraceID{7}
	)

	app.Instrumentation(func(ctx context.Context, op string, _ ...any) func(error) {
		if op == corehttp.InstrumentationRequest {
			_, bounded := ctx.Deadline()

			if bounded && azugo.RequestContext(ctx) == own.Load() &&
				trace.SpanContextFromContext(ctx).TraceID() == traceID {
				seen.Add(1)
			}
		}

		return func(error) {}
	})

	served(t, app, func(ctx *azugo.Context) {
		own.Store(ctx)
		ctx.SetContext(trace.ContextWithSpanContext(ctx.Context(), trace.NewSpanContext(trace.SpanContextConfig{
			TraceID: traceID, SpanID: trace.SpanID{1}, TraceFlags: trace.FlagsSampled,
		})))

		qt.Check(t, qt.IsNil(c.GetJSON(ctx, "svc:api", "read", srv.URL+"/x", nil)))
	})

	qt.Check(t, qt.Equals(seen.Load(), int32(1)))
}
