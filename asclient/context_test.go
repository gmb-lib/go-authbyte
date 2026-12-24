package asclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-platform-kit/propagation"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	otelprop "go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"

	"github.com/gmb-lib/go-authbyte/internal/outbound/outboundtest"
)

func recordedRevoke(t *testing.T, check func(t *testing.T, d *outboundtest.Dialled, call func(*azugo.Context) error)) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)

	key, err := GenerateKey()
	qt.Assert(t, qt.IsNil(err))

	for name, form := range outboundtest.Forms {
		t.Run(name, func(t *testing.T) {
			d := &outboundtest.Dialled{}
			c := New(srv.URL, srv.URL, "client-1", "https://app/callback", WithHTTPClient(d.Client()))

			check(t, d, func(ctx *azugo.Context) error {
				cx, cancel := form(ctx)
				defer cancel()

				return c.Revoke(cx, key, "refresh-1")
			})
		})
	}
}

func TestADialNeverReadsALaterRequest(t *testing.T) {
	recordedRevoke(t, outboundtest.LaterRequests)
}

func TestDialsReadLateUnderLoad(t *testing.T) {
	recordedRevoke(t, outboundtest.ConcurrentLateReads)
}

type wrapperKey struct{}

// What a wrapper adds to a request context reaches the wire, as does the
// correlation id the request itself carries.
func TestTheCorrelationIDAndTraceReachTheWire(t *testing.T) {
	otel.SetTextMapPropagator(otelprop.NewCompositeTextMapPropagator(otelprop.TraceContext{}, otelprop.Baggage{}))
	t.Cleanup(func() { otel.SetTextMapPropagator(otelprop.NewCompositeTextMapPropagator()) })

	headers := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Clone()
	}))
	t.Cleanup(srv.Close)

	c := New(srv.URL, srv.URL, "client-1", "https://app/callback")
	key, err := GenerateKey()
	qt.Assert(t, qt.IsNil(err))

	traceID := trace.TraceID{1, 2, 3}
	member, err := baggage.NewMember("colour", "blue")
	qt.Assert(t, qt.IsNil(err))
	bag, err := baggage.New(member)
	qt.Assert(t, qt.IsNil(err))

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	var send func(ctx *azugo.Context) context.Context

	app.Get("/x", func(ctx *azugo.Context) {
		ctx.Context().SetUserValue(propagation.RequestValueName(), "corr-request")
		qt.Check(t, qt.IsNil(c.Revoke(send(ctx), key, "refresh-1")))
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	call := func(with func(ctx *azugo.Context) context.Context) http.Header {
		send = with
		resp, err := app.TestClient().Get("/x")
		qt.Assert(t, qt.IsNil(err))
		fasthttp.ReleaseResponse(resp)

		return <-headers
	}

	own := call(func(ctx *azugo.Context) context.Context { return ctx })
	qt.Check(t, qt.Equals(own.Get(propagation.HeaderCorrelationID), "corr-request"))

	wrapped := call(func(ctx *azugo.Context) context.Context { return context.WithValue(ctx, wrapperKey{}, 1) })
	qt.Check(t, qt.Equals(wrapped.Get(propagation.HeaderCorrelationID), "corr-request"))

	added := call(func(ctx *azugo.Context) context.Context {
		cx := propagation.WithCorrelationID(ctx, "corr-wrapper")
		cx = trace.ContextWithSpanContext(cx, trace.NewSpanContext(trace.SpanContextConfig{
			TraceID: traceID, SpanID: trace.SpanID{4, 5}, TraceFlags: trace.FlagsSampled,
		}))

		return baggage.ContextWithBaggage(cx, bag)
	})
	qt.Check(t, qt.Equals(added.Get(propagation.HeaderCorrelationID), "corr-wrapper"))
	qt.Check(t, qt.IsTrue(strings.Contains(added.Get("Traceparent"), traceID.String())))
	qt.Check(t, qt.Equals(added.Get("Baggage"), "colour=blue"))
}
