package authclient

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/gmb-lib/go-authbyte/dpop"
	"github.com/gmb-lib/go-authbyte/internal/outbound"
	"github.com/gmb-lib/go-platform-kit/propagation"
)

// BackgroundResponse is the result of a background (non-request-scoped)
// service-to-service call made via DoService.
type BackgroundResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// DoService performs a DPoP-bound, service-token-authenticated request to
// fullURL from a background context — the counterpart of the request-scoped
// GetJSON/PostJSON for callers that have no *azugo.Context (e.g. a core.Tasker
// background job such as the web-eid engine's trust-bundle sync). It acquires
// and caches the service token for (audience, scope), attaches a fresh DPoP
// proof, transparently retries once on a resource DPoP-Nonce challenge, and
// returns the raw status/headers/body so the caller can act on a 304 / ETag
// itself. It uses the client's own net/http transport (not the framework
// request client).
func (c *Client) DoService(ctx context.Context, audience, scope, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	token, err := c.AcquireServiceToken(ctx, audience, scope)
	if err != nil {
		return nil, err
	}

	return c.doBackground(ctx, audience, token, method, fullURL, reqHeader, body)
}

// DoServiceForTenant is DoService for a service account that is also a member of
// an organisation, acting for it: the token it uses carries that organisation, so
// a callee that scopes by organisation reads it from the token rather than from
// anything this call puts in the request.
//
// The organisation is per CALL and not per client, because one service commonly
// acts for many — an edge serving every tenant is the ordinary shape.
func (c *Client) DoServiceForTenant(ctx context.Context, audience, scope, tenant, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	token, err := c.AcquireServiceTokenForTenant(ctx, audience, scope, tenant)
	if err != nil {
		return nil, err
	}

	return c.doBackground(ctx, audience, token, method, fullURL, reqHeader, body)
}

// DoServiceOnBehalf is DoService acting on behalf of the end user (subjectSub):
// it obtains a delegated token by exchanging subjectToken (RFC 8693) instead of
// a plain service token, so the callee owner-filters on the user subject
// exactly as for a direct user call. Used when a service composes a downstream
// call for a logged-in user (e.g. fetching that user's document).
func (c *Client) DoServiceOnBehalf(ctx context.Context, audience, scope, subjectSub, subjectToken, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	token, err := c.AcquireDelegatedToken(ctx, audience, scope, subjectSub, subjectToken)
	if err != nil {
		return nil, err
	}

	return c.doBackground(ctx, audience, token, method, fullURL, reqHeader, body)
}

// DoServiceWithTimeout is DoService with a per-call overall timeout replacing
// the client's default. Use it for operations that legitimately outlast the
// default ceiling — for example a long-term-archival document validation,
// where the upstream work alone can take tens of seconds. The token
// acquisition still runs under the default (it must be fast); only the
// resource call runs under the given timeout.
func (c *Client) DoServiceWithTimeout(ctx context.Context, timeout time.Duration, audience, scope, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	token, err := c.AcquireServiceToken(ctx, audience, scope)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return c.doBackgroundWith(ctx, c.httpcNoTimeout, audience, token, method, fullURL, reqHeader, body)
}

// DoServiceOnBehalfWithTimeout is DoServiceOnBehalf with a per-call overall
// timeout replacing the client's default — the on-behalf counterpart of
// DoServiceWithTimeout. The token exchange still runs under the default; only
// the resource call runs under the given timeout.
func (c *Client) DoServiceOnBehalfWithTimeout(ctx context.Context, timeout time.Duration, audience, scope, subjectSub, subjectToken, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	token, err := c.AcquireDelegatedToken(ctx, audience, scope, subjectSub, subjectToken)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return c.doBackgroundWith(ctx, c.httpcNoTimeout, audience, token, method, fullURL, reqHeader, body)
}

// Thumbprint answers the JWK thumbprint (RFC 7638) of this client's own DPoP
// key: what a token minted for this client's calls carries as cnf.jkt, so the
// proofs the client signs for it are accepted.
func (c *Client) Thumbprint() string {
	return c.jkt
}

// DoWithToken is DoService with a token the caller already holds instead of one
// this client fetches: a token the caller minted itself, bound to this client's
// key (Thumbprint). Nothing is asked of the token endpoint. The request gets the
// same fresh DPoP proof, resource-nonce retry and correlation id as every other
// call, and the answer is returned as it came, a refusal included. nonceKey
// scopes the cached resource nonce: the callee's audience. An empty token is
// refused before anything is sent.
func (c *Client) DoWithToken(ctx context.Context, nonceKey, token, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("auth-client: %s %s: the token is empty", strings.ToUpper(method), fullURL)
	}

	return c.doBackground(ctx, nonceKey, token, method, fullURL, reqHeader, body)
}

// DoWithTokenWithTimeout is DoWithToken with a per-call overall timeout replacing
// the client's default, for a call that legitimately outlasts it — the counterpart
// of DoServiceWithTimeout for a token the caller holds. The timeout covers the
// whole call: the first request, the one repeated after a nonce challenge, and
// reading the answer. An earlier deadline of ctx still holds. A timeout of zero or
// less is refused before anything is sent, as an empty token is.
func (c *Client) DoWithTokenWithTimeout(ctx context.Context, timeout time.Duration, nonceKey, token, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("auth-client: %s %s: the token is empty", strings.ToUpper(method), fullURL)
	}
	if timeout <= 0 {
		return nil, fmt.Errorf("auth-client: %s %s: a timeout of %s", strings.ToUpper(method), fullURL, timeout)
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return c.doBackgroundWith(ctx, c.httpcNoTimeout, nonceKey, token, method, fullURL, reqHeader, body)
}

// doBackground issues the request with the given token through the client's own
// net/http transport (not the framework request client), attaching a fresh DPoP
// proof and retrying once on a resource DPoP-Nonce challenge. nonceKey scopes
// the cached resource nonce (the target audience).
func (c *Client) doBackground(ctx context.Context, nonceKey, token, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	return c.doBackgroundWith(ctx, c.httpc, nonceKey, token, method, fullURL, reqHeader, body)
}

// BufferedBodyLimit is the most of an answer's body the buffered calls (DoService
// and its forms, DoWithToken and its form) hold in memory: 16 MiB. An answer longer than this
// is refused with *ResponseTooLargeError, never cut short. File bytes go through
// the streamed calls (DoServiceStream and its forms), which hold none of the body.
const BufferedBodyLimit int64 = 1 << 24

// challengeDrainLimit is the most of a nonce challenge's body that is read and
// thrown away before the request is repeated, so the connection can be reused.
const challengeDrainLimit int64 = 1 << 20

// doBackgroundWith is doBackground on an explicit http client, so a per-call
// timeout variant can run on the timeout-free client under its own context
// deadline while everything else keeps the default client-level ceiling.
//
// The whole body is read, up to BufferedBodyLimit. An answer longer than that is
// *ResponseTooLargeError, and a body that cannot be read to the end its answer
// declares (the connection lost, the deadline passed) is an error: a caller never
// gets a shortened body as if it were the whole answer. An answer that declares
// no length ends where the connection ends, so a cut there cannot be seen; every
// Go and fasthttp service declares one.
func (c *Client) doBackgroundWith(ctx context.Context, httpc *http.Client, nonceKey, token, method, fullURL string, reqHeader http.Header, body []byte) (*BackgroundResponse, error) {
	method = strings.ToUpper(method)

	// net/http may read its context after the call answered; see package outbound.
	// The answer's body is read below, so the context lives until this returns.
	ctx, stop := outbound.Context(ctx)
	defer stop()

	resp, err := c.send(ctx, httpc, nonceKey, token, method, fullURL, reqHeader, body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := readCapped(resp.Body, BufferedBodyLimit, method, fullURL)
	if err != nil {
		return nil, err
	}

	return &BackgroundResponse{
		StatusCode: resp.StatusCode,
		Header:     resp.Header.Clone(),
		Body:       respBody,
	}, nil
}

// send issues the request with the given token through httpc, attaching a fresh
// DPoP proof and the correlation id, and retries once on a resource DPoP-Nonce
// challenge. It answers the response with its body unread: the caller reads and
// closes it. method is already upper-case. ctx is one outbound.Context answered,
// never a request's own: the caller stops it once it is done with the body.
func (c *Client) send(ctx context.Context, httpc *http.Client, nonceKey, token, method, fullURL string, reqHeader http.Header, body []byte) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := c.newSignedRequest(ctx, nonceKey, token, method, fullURL, reqHeader, body)
		if err != nil {
			return nil, err
		}

		resp, err := httpc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("auth-client: %s %s: %w", method, fullURL, err)
		}

		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			if n := resp.Header.Get(headerDPoPNonce); n != "" {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, challengeDrainLimit))
				_ = resp.Body.Close()
				c.setResourceNonce(nonceKey, n)

				continue
			}
		}

		return resp, nil
	}

	return nil, fmt.Errorf("auth-client: %s %s failed after nonce retry", method, fullURL)
}

// newSignedRequest builds one attempt of a call: the caller's headers, the
// correlation id, the token and a fresh DPoP proof carrying the cached resource
// nonce for nonceKey.
func (c *Client) newSignedRequest(ctx context.Context, nonceKey, token, method, fullURL string, reqHeader http.Header, body []byte) (*http.Request, error) {
	proof, err := dpop.GenerateProof(c.dpopKey, method, fullURL, token, c.resourceNonce(nonceKey))
	if err != nil {
		return nil, err
	}

	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return nil, err
	}
	for k, vs := range reqHeader {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	// Carry the correlation id across the hop so the callee logs under the
	// same id — it rides the caller's context. Set only when present.
	if cid := propagation.CorrelationID(ctx); cid != "" {
		req.Header.Set(propagation.HeaderCorrelationID, cid)
	}
	req.Header.Set(headerAuthorization, "DPoP "+token)
	req.Header.Set(headerDPoP, proof)
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	return req, nil
}

// readCapped reads r to its end when it holds at most limit bytes. A longer body
// is *ResponseTooLargeError and a read that fails is an error wrapping the cause;
// neither answers the bytes read so far.
func readCapped(r io.Reader, limit int64, method, fullURL string) ([]byte, error) {
	if limit < 0 {
		return nil, fmt.Errorf("auth-client: %s %s: a read limit of %d bytes", method, fullURL, limit)
	}
	// One byte past the limit tells a body of exactly limit bytes from a longer
	// one; at the largest limit there is no byte past it to read.
	n := limit
	if n < math.MaxInt64 {
		n++
	}
	b, err := io.ReadAll(io.LimitReader(r, n))
	if err != nil {
		return nil, fmt.Errorf("auth-client: %s %s: reading the answer: %w", method, fullURL, err)
	}
	if int64(len(b)) > limit {
		return nil, &ResponseTooLargeError{Method: method, URL: fullURL, Limit: limit}
	}

	return b, nil
}
