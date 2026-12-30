package authclient

import (
	"errors"
	"io"
	"math"
	"strings"

	"azugo.io/azugo"
	"go.uber.org/zap"
)

// Inbound header names.
const (
	headerAuthorization = "Authorization"
	headerDPoP          = "DPoP"
	headerDPoPNonce     = "DPoP-Nonce"
	headerWWWAuth       = "WWW-Authenticate"
)

// Authenticate returns middleware that requires a valid DPoP-bound token. On
// any validation failure it returns the appropriate 401/403 and stops the
// chain; a missing/stale nonce yields a 401 carrying a fresh DPoP-Nonce so the
// caller can transparently retry.
func (c *Client) Authenticate() azugo.RequestHandlerFunc {
	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			if !c.handle(ctx) {
				return
			}

			next(ctx)
		}
	}
}

// TryAuthenticate behaves like Authenticate when an Authorization header is
// present, but lets anonymous requests through untouched.
func (c *Client) TryAuthenticate() azugo.RequestHandlerFunc {
	return func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			if ctx.Header.Get(headerAuthorization) == "" {
				next(ctx)

				return
			}

			if !c.handle(ctx) {
				return
			}

			next(ctx)
		}
	}
}

// handle runs validation and writes any error/challenge response. It returns
// true when the request should proceed to the next handler.
func (c *Client) handle(ctx *azugo.Context) bool {
	tokenStr := bearerToken(ctx.Header.Get(headerAuthorization))

	res, err := c.validate(ctx, tokenStr)
	if err != nil {
		// Say inwardly which check failed. The caller still gets an undifferentiated
		// 401 — it is not told which half of a guess was right — but without this
		// line a refused background write is indistinguishable from a forged one,
		// and the service that refused it is the only place that knows.
		var rf refusal
		if errors.As(err, &rf) {
			err = rf.public
			ctx.Log().Warn("refused a request at the auth gate",
				zap.String("reason", rf.reason), zap.Error(rf.cause))
		}

		ctx.Error(err)

		var de dpopError
		if errors.As(err, &de) {
			ctx.Header.Set(headerWWWAuth, `DPoP error="`+de.code+`"`)
		}

		return false
	}

	if res.needNonce {
		c.discardRequestBody(ctx)

		// The headers go on the answer before the error is rendered: the renderer
		// writes its log line then, and can tell a challenge from a refusal only
		// by what the answer already carries.
		ctx.Header.SetAlways(headerDPoPNonce, res.nonceToSend)
		ctx.Header.SetAlways(headerWWWAuth, `DPoP error="use_dpop_nonce"`)
		ctx.Error(errUnauthorized)

		// And again, for an error handler that builds the answer anew: without
		// them the caller gets no nonce to repeat the request with.
		ctx.Header.Set(headerDPoPNonce, res.nonceToSend)
		ctx.Header.Set(headerWWWAuth, `DPoP error="use_dpop_nonce"`)

		return false
	}

	ctx.SetUser(res.user)

	return true
}

// discardRequestBody reads the rest of the request body and throws it away, up
// to the configured limit, before a nonce challenge is answered.
//
// The challenge is the one refusal a correct caller recovers from: it repeats
// the request with the nonce. The web server, though, closes the connection when
// a handler returns with a large part of a streamed body still unread, and the
// caller then loses the answer along with the connection and cannot retry. Taking
// the body off the wire first lets the answer reach the caller on a connection
// that stays open.
//
// Nothing is read when reading is switched off, when the request has no body
// (the server streams every body, so only a request without one is skipped) or
// when its declared length is over the limit. A body of undeclared length is read
// up to the limit. A read that fails does not change the answer: the caller still
// gets the challenge. The connection may still end, since a timeout or a reset
// ends it, and the body is then lost with it. The body is not kept or logged.
// The check that only a caller who holds the token's key reaches this is made
// before it, in validate.
func (c *Client) discardRequestBody(ctx *azugo.Context) {
	limit := c.cfg.DPoPChallengeDrainLimit
	if limit <= 0 || !ctx.Request().IsBodyStream() {
		return
	}

	// The framework's own limit on a request body is meant for what a handler
	// keeps and is far below the limit set here, so it is raised for this read.
	// The request is answered right after, so it reaches no handler.
	ctx.SetMaxBodySize(int(min(limit, math.MaxInt32)))

	// An over-long declared length is refused by the framework before any byte is
	// read, and an undeclared one stops at the limit; both leave the body unread
	// and the answer unchanged.
	_, _ = ctx.Body.WriteTo(io.Discard)
}

// bearerToken strips a "DPoP" or "Bearer" auth scheme prefix, returning the
// raw token. It is lenient: a bare token with no scheme is returned as-is.
func bearerToken(header string) string {
	header = strings.TrimSpace(header)
	if header == "" {
		return ""
	}

	if scheme, tok, ok := strings.Cut(header, " "); ok {
		switch strings.ToLower(scheme) {
		case "dpop", "bearer":
			return strings.TrimSpace(tok)
		}
	}

	return header
}
