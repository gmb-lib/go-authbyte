// Package outbound prepares a caller's context for a call made with net/http.
//
// A request's context (*azugo.Context, and fasthttp's *RequestCtx under it) is
// reused for a later request, and net/http can keep reading a call's context
// after the call answered: a dial it started goes on in the background. Such a
// late reader of the reused context would read a later request's values. Every
// call this library makes with net/http therefore takes its context from here.
package outbound

import (
	"context"
	"errors"
	"time"

	"azugo.io/azugo"
	"github.com/gmb-lib/go-platform-kit/propagation"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttpadaptor"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/trace"
)

// Context answers the context to hand to net/http in place of ctx, and a stop
// function to call once the call is finished, its answer's body included.
//
// A request's context here is an Azugo request context, a *fasthttp.RequestCtx,
// or the context of a request fasthttp's net/http adaptor made of one, each as
// it is or wrapped. A wrapper around a *fasthttp.RequestCtx that did not come
// through the adaptor cannot be told apart, and counts as none.
//
// A context with no request context behind it is answered as it is. An Azugo
// request context itself is answered as its Unpooled form, which is cancelled
// with the request as the context itself is. Any other is answered as a new
// context that keeps ctx's deadline and cancellation and no others, so a caller
// that removed the request's cancellation does not get it back. It holds its
// own copy of the trace span, the baggage, the correlation id and the app
// instance id. Behind an Azugo request context it also reads the request's
// values until the request ends; behind fasthttp's it has no other values.
//
// A deadline that passes is reported as DeadlineExceeded: a cause the caller
// gave with context.WithTimeoutCause or WithDeadlineCause may be lost.
//
// Context must be called while the request is still being served.
func Context(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		return ctx, func() {}
	}

	rc := azugo.RequestContext(ctx)
	fc := fasthttpContext(ctx)

	// ctx is neither the parent nor the value source of the answer: whatever it
	// reads from the request's context would be read late through it.
	var out context.Context
	switch {
	case rc != nil:
		if c, ok := ctx.(*azugo.Context); ok && c == rc {
			return rc.Unpooled(), func() {}
		}
		out = context.WithoutCancel(rc.Unpooled())
	case fc != nil:
		out = context.Background()
	default:
		return ctx, func() {}
	}

	out = carry(out, ctx)

	// Read now: a wrapper that sets no deadline of its own answers this from the
	// request context.
	deadline, bounded := ctx.Deadline()
	stopTimer := context.CancelFunc(func() {})
	if bounded {
		out, stopTimer = context.WithDeadline(out, deadline)
	}

	out, cancel := context.WithCancelCause(out)

	end := func() {
		// A deadline that has passed is left to the timer above, so the call
		// reports DeadlineExceeded and not a cancellation.
		if bounded && errors.Is(ctx.Err(), context.DeadlineExceeded) && !time.Now().Before(deadline) {
			return
		}
		cancel(context.Cause(ctx))
	}

	unhook := func() bool { return true }
	switch {
	case ctx.Err() != nil:
		// Already over: cancel before anything is sent.
		end()
	case fc != nil && ctx.Done() == fc.Done():
		// ctx has no cancellation of its own, only the server's shutdown. The
		// channel is watched by itself, because reading the cause from ctx then
		// would read a *fasthttp.RequestCtx that may be serving another request.
		unhook = context.AfterFunc(closing{fc.Done()}, func() { cancel(context.Canceled) })
	default:
		// Watching ctx is safe after the call has returned. A wrapper with its
		// own done channel is watched without touching the request's context.
		// One that answers an Azugo request context's channel has Done called on
		// it here, while the request is served: Azugo counts the channels it
		// handed out and reuses a context only when the count is zero. Its
		// AfterFunc method takes two off the count, for the two calls the
		// standard library makes before using it. So doneOnly hides an AfterFunc
		// method promoted from the request context, which would leave the count
		// at zero and end reading a later request's context; a caller that
		// calls that method directly can do the same.
		unhook = context.AfterFunc(doneOnly{ctx}, end)
	}

	return out, func() {
		unhook()
		cancel(nil)
		stopTimer()
	}
}

// Detached answers a context for work that must not end with its caller, such as
// a fetch several callers wait for: ctx's trace span, baggage, correlation id
// and app instance id, and neither its deadline nor its cancellation. The caller
// gives the work its own limit.
//
// A context with no request context behind it keeps all its values. Behind a
// request's context only the four named are kept, copied now, because the
// request's context is reused once it has been served; so Detached must be
// called while it is.
func Detached(ctx context.Context) context.Context {
	if azugo.RequestContext(ctx) == nil && fasthttpContext(ctx) == nil {
		return context.WithoutCancel(ctx)
	}

	return carry(context.Background(), ctx)
}

// carry copies onto out what of from travels with a call.
func carry(out, from context.Context) context.Context {
	if span := trace.SpanFromContext(from); span.SpanContext().IsValid() {
		out = trace.ContextWithSpan(out, span)
	}
	// Copied when empty too, so baggage a wrapper removed does not come back
	// from the request.
	out = baggage.ContextWithBaggage(out, baggage.FromContext(from))
	out = propagation.WithCorrelationID(out, propagation.CorrelationID(from))

	return propagation.WithAppInstanceID(out, propagation.AppInstanceID(from))
}

// fasthttpContext answers the *fasthttp.RequestCtx ctx is, or the one the
// adaptor's request context it wraps was made of, or nil.
func fasthttpContext(ctx context.Context) *fasthttp.RequestCtx {
	if c, ok := ctx.(*fasthttp.RequestCtx); ok {
		return c
	}
	c, _ := ctx.Value(fasthttpadaptor.RequestCtxKey).(*fasthttp.RequestCtx)

	return c
}

// doneOnly is a context without any method beyond context.Context's.
type doneOnly struct{ context.Context }

// closing is a context of a done channel and nothing else.
type closing struct{ done <-chan struct{} }

func (closing) Deadline() (time.Time, bool) { return time.Time{}, false }

func (c closing) Done() <-chan struct{} { return c.done }

func (c closing) Err() error {
	select {
	case <-c.done:
		return context.Canceled
	default:
		return nil
	}
}

func (closing) Value(any) any { return nil }
