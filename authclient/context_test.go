package authclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/internal/outbound/outboundtest"
)

type contextForm = func(*azugo.Context) (context.Context, context.CancelFunc)

// streamForms are the contexts a handler hands a streamed call, which needs a
// deadline: one tied to the request and one detached from its cancellation.
var streamForms = map[string]contextForm{
	"tied": func(ctx *azugo.Context) (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, 30*time.Second)
	},
	"detached": func(ctx *azugo.Context) (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	},
}

// recordedClient answers a client that sends its token calls and resource calls
// through d.
func recordedClient(t *testing.T, d *outboundtest.Dialled) (*Client, string) {
	t.Helper()

	s := newCaseServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{}"))
	})
	c := newTestClient(t, s.URL)
	c.httpc = d.Client()
	c.httpcNoTimeout = d.Client()

	return c, s.URL
}

type recordedCall = func(c *Client, url string, ctx context.Context) error

func exchangeCall(c *Client, _ string, ctx context.Context) error {
	_, err := c.ExchangeDelegatedToken(ctx, "svc:document", "documents:read", "subject-token")

	return err
}

func serviceCall(c *Client, url string, ctx context.Context) error {
	_, err := c.DoService(ctx, "svc:document", "documents:read", http.MethodGet, url+"/f", nil, nil)

	return err
}

func streamCall(c *Client, url string, ctx context.Context) error {
	res, err := c.DoServiceStream(ctx, "svc:document", "documents:read", http.MethodGet, url+"/f", nil, nil)
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, res.Body)

	return errors.Join(err, res.Body.Close())
}

func recordedPaths() map[string]struct {
	call  recordedCall
	forms map[string]contextForm
} {
	return map[string]struct {
		call  recordedCall
		forms map[string]contextForm
	}{
		"token":   {exchangeCall, outboundtest.Forms},
		"service": {serviceCall, outboundtest.Forms},
		"stream":  {streamCall, streamForms},
	}
}

func TestADialNeverReadsALaterRequest(t *testing.T) {
	for path, p := range recordedPaths() {
		for name, form := range p.forms {
			t.Run(path+"/"+name, func(t *testing.T) {
				d := &outboundtest.Dialled{}
				c, url := recordedClient(t, d)

				outboundtest.LaterRequests(t, d, func(ctx *azugo.Context) error {
					cx, cancel := form(ctx)
					defer cancel()

					return p.call(c, url, cx)
				})
			})
		}
	}
}

func TestDialsReadLateUnderLoad(t *testing.T) {
	for path, p := range recordedPaths() {
		for name, form := range p.forms {
			t.Run(path+"/"+name, func(t *testing.T) {
				d := &outboundtest.Dialled{}
				c, url := recordedClient(t, d)

				outboundtest.ConcurrentLateReads(t, d, func(ctx *azugo.Context) error {
					cx, cancel := form(ctx)
					defer cancel()

					return p.call(c, url, cx)
				})
			})
		}
	}
}

// inRequest runs fn inside a handler.
func inRequest(t *testing.T, fn func(ctx *azugo.Context)) {
	t.Helper()

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	app.Get("/x", func(ctx *azugo.Context) {
		fn(ctx)
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	resp, err := app.TestClient().Get("/x")
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNoContent))
	fasthttp.ReleaseResponse(resp)
}

// hangingServer answers a token at once unless tokensHang, and never answers a
// resource call.
func hangingServer(t *testing.T, tokensHang bool) *httptest.Server {
	t.Helper()

	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") && !tokensHang {
			_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":300}`))

			return
		}
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
	}))
	t.Cleanup(s.Close)
	t.Cleanup(func() { close(release) })

	return s
}

func TestAWrappersTimeoutAndCancelStillEndTheCall(t *testing.T) {
	calls := map[string]struct {
		call       recordedCall
		tokensHang bool
	}{
		"token":   {exchangeCall, true},
		"service": {serviceCall, false},
		"stream":  {streamCall, false},
	}
	for name, p := range calls {
		t.Run(name+"/timeout", func(t *testing.T) {
			s := hangingServer(t, p.tokensHang)
			c := newTestClient(t, s.URL)

			inRequest(t, func(ctx *azugo.Context) {
				cx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()

				qt.Check(t, qt.ErrorIs(p.call(c, s.URL, cx), context.DeadlineExceeded))
			})
		})
		t.Run(name+"/cancel", func(t *testing.T) {
			s := hangingServer(t, p.tokensHang)
			c := newTestClient(t, s.URL)

			inRequest(t, func(ctx *azugo.Context) {
				// The deadline is for the streamed call, which refuses to run without one.
				cx, stop := context.WithTimeout(ctx, 8*time.Second)
				defer stop()
				cx, cancel := context.WithCancel(cx)
				defer time.AfterFunc(200*time.Millisecond, cancel).Stop()
				defer cancel()

				qt.Check(t, qt.ErrorIs(p.call(c, s.URL, cx), context.Canceled))
			})
		})
	}
}

// piecesServer answers a token, and then ten flushed pieces of 64 KiB. With
// stall it sends the first piece and no more.
func piecesServer(t *testing.T, stall bool) *caseServer {
	t.Helper()

	return newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		for range 10 {
			_, _ = w.Write(make([]byte, 64<<10))
			w.(http.Flusher).Flush()
			if stall {
				select {
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}

				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

// sentContexts keeps the context of each resource request it sends on.
type sentContexts struct {
	base http.RoundTripper
	ctxs []context.Context
}

func (s *sentContexts) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(r.URL.Path, "/token") {
		s.ctxs = append(s.ctxs, r.Context())
	}

	return s.base.RoundTrip(r)
}

func TestClosingAStreamedBodyStopsItsContext(t *testing.T) {
	s := piecesServer(t, false)
	c := newTestClient(t, s.URL)
	sent := &sentContexts{base: c.httpcNoTimeout.Transport}
	c.httpcNoTimeout.Transport = sent

	inRequest(t, func(ctx *azugo.Context) {
		// Nothing but the stop ends this context while the handler runs.
		cx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()

		res, err := c.DoServiceStream(cx, "svc:document", "documents:read", http.MethodGet, s.URL+"/f", nil, nil)
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.HasLen(sent.ctxs, 1))
		qt.Check(t, qt.IsNil(sent.ctxs[0].Err()))

		qt.Check(t, qt.IsNil(res.Body.Close()))
		qt.Check(t, qt.ErrorIs(sent.ctxs[0].Err(), context.Canceled))
	})
}

// streamAfterHandler makes a streamed call in a handler, with a detached context
// of the given timeout, and reads the body once the handler has returned.
func streamAfterHandler(t *testing.T, s *caseServer, timeout time.Duration) (int64, error) {
	t.Helper()

	c := newTestClient(t, s.URL)

	var (
		res    *StreamResponse
		cancel context.CancelFunc
	)
	inRequest(t, func(ctx *azugo.Context) {
		var (
			cx  context.Context
			err error
		)
		cx, cancel = context.WithTimeout(context.WithoutCancel(ctx), timeout) //nolint:gosec // cancel is called below, when the body is closed.
		res, err = c.DoServiceStream(cx, "svc:document", "documents:read", http.MethodGet, s.URL+"/f", nil, nil)
		qt.Check(t, qt.IsNil(err))
	})
	qt.Assert(t, qt.IsNotNil(res))

	body := res.BodyWithCancel(cancel)
	defer func() { _ = body.Close() }()

	return io.Copy(io.Discard, body)
}

func TestAStreamedBodyIsReadWholeAfterTheHandlerReturned(t *testing.T) {
	n, err := streamAfterHandler(t, piecesServer(t, false), 30*time.Second)

	qt.Check(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(n, int64(10*64<<10)))
}

func TestAStreamedBodyEndsAtItsDeadlineAfterTheHandlerReturned(t *testing.T) {
	n, err := streamAfterHandler(t, piecesServer(t, true), 500*time.Millisecond)

	qt.Check(t, qt.ErrorIs(err, context.DeadlineExceeded))
	qt.Check(t, qt.IsTrue(n < 10*64<<10))
}
