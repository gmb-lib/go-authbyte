package outbound_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-platform-kit/propagation"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/internal/outbound"
)

func testApp(t *testing.T, handler func(ctx *azugo.Context)) func() {
	t.Helper()

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	app.Get("/x", func(ctx *azugo.Context) {
		handler(ctx)
		ctx.StatusCode(fasthttp.StatusNoContent)
	})

	return func() {
		resp, err := app.TestClient().Get("/x")
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNoContent))
		fasthttp.ReleaseResponse(resp)
	}
}

type valueKey struct{}

func TestAContextWithNoRequestIsAnsweredAsItIs(t *testing.T) {
	for _, ctx := range []context.Context{
		context.Background(),
		context.WithValue(context.Background(), valueKey{}, 1),
	} {
		got, stop := outbound.Context(ctx)
		stop()

		if got != ctx {
			t.Errorf("got another context for %v", ctx)
		}
	}
}

// ended waits a moment for ctx to be over.
func ended(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(2 * time.Second):
		return false
	}
}

func TestOnlyACallerStillTiedToTheRequestEndsWithIt(t *testing.T) {
	var tied, valued, detached context.Context

	get := testApp(t, func(ctx *azugo.Context) {
		cx, cancel := context.WithCancel(ctx)
		t.Cleanup(cancel)
		tied, _ = outbound.Context(cx)
		valued, _ = outbound.Context(context.WithValue(ctx, valueKey{}, 1))
		detached, _ = outbound.Context(context.WithoutCancel(ctx))

		qt.Check(t, qt.IsNil(tied.Err()))
		qt.Check(t, qt.IsNil(valued.Err()))
	})
	get()

	qt.Check(t, qt.IsTrue(ended(tied)))
	qt.Check(t, qt.ErrorIs(tied.Err(), context.Canceled))
	qt.Check(t, qt.IsTrue(ended(valued)))
	qt.Check(t, qt.ErrorIs(valued.Err(), context.Canceled))
	qt.Check(t, qt.IsNil(detached.Err()))
}

func TestAWrappersDeadlineAndCancellationAreKept(t *testing.T) {
	get := testApp(t, func(ctx *azugo.Context) {
		want := time.Now().Add(time.Hour)
		cx, cancel := context.WithDeadline(ctx, want)
		defer cancel()

		out, stop := outbound.Context(cx)
		defer stop()
		got, ok := out.Deadline()
		qt.Check(t, qt.IsTrue(ok))
		qt.Check(t, qt.IsTrue(got.Equal(want)))

		cancel()
		qt.Check(t, qt.IsTrue(ended(out)))
		qt.Check(t, qt.ErrorIs(out.Err(), context.Canceled))

		// A context that is already over is over at once.
		over, stopOver := outbound.Context(cx)
		defer stopOver()
		qt.Check(t, qt.ErrorIs(over.Err(), context.Canceled))

		short, cancelShort := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancelShort()
		timed, stopTimed := outbound.Context(short)
		defer stopTimed()
		qt.Check(t, qt.IsTrue(ended(timed)))
		qt.Check(t, qt.IsTrue(errors.Is(timed.Err(), context.DeadlineExceeded)))
	})
	get()
}

func TestTheCorrelationAndAppInstanceIDsOutliveTheRequest(t *testing.T) {
	var out context.Context

	get := testApp(t, func(ctx *azugo.Context) {
		ctx.Context().SetUserValue(propagation.RequestValueName(), "corr-1")
		ctx.Context().SetUserValue(propagation.AppInstanceRequestValueName(), "app-1")
		out, _ = outbound.Context(context.WithoutCancel(ctx))
	})
	get()

	qt.Check(t, qt.Equals(propagation.CorrelationID(out), "corr-1"))
	qt.Check(t, qt.Equals(propagation.AppInstanceID(out), "app-1"))
}

func TestStopReleasesTheContext(t *testing.T) {
	get := testApp(t, func(ctx *azugo.Context) {
		out, stop := outbound.Context(context.WithValue(ctx, valueKey{}, 1))
		qt.Check(t, qt.IsNil(out.Err()))

		stop()
		qt.Check(t, qt.ErrorIs(out.Err(), context.Canceled))
	})
	get()
}

// embedding is a wrapper that takes every method of the request context, its
// AfterFunc among them.
type embedding struct{ *azugo.Context }

// Such a wrapper is watched through the request context's done channel, so Azugo
// keeps that context from later requests.
func TestAWatchedRequestContextIsNotReused(t *testing.T) {
	var (
		watched []*azugo.Context
		reused  int
		watch   = true
	)

	get := testApp(t, func(ctx *azugo.Context) {
		if !watch {
			for _, c := range watched {
				if c == ctx {
					reused++
				}
			}

			return
		}
		_, stop := outbound.Context(embedding{ctx})
		stop()
		watched = append(watched, ctx)
	})

	for range 5 {
		get()
	}
	watch = false
	for range 50 {
		get()
	}

	qt.Check(t, qt.Equals(reused, 0))
}
