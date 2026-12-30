package authclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gmb-lib/go-authbyte/dpop"
	"github.com/gmb-lib/go-authbyte/internal/outbound"
	"github.com/gmb-lib/go-platform-kit/propagation"

	"azugo.io/azugo"
	"github.com/golang-jwt/jwt/v5"
	"github.com/valyala/fasthttp"
)

// RFC 8693 token exchange: the grant + the access-token type URI used for the
// subject token, when acquiring a token that acts on behalf of a user.
const (
	grantTokenExchange   = "urn:ietf:params:oauth:grant-type:token-exchange"
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
)

// tokenResponse is the OAuth2 token-endpoint response.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// AcquireServiceToken returns a DPoP-bound service token for the given target
// audience and scope, minting one via client-credentials if none is cached or
// the cached one is near expiry. Tokens are cached per (audience, scope) and
// refreshed early (ServiceTokenEarlyRefresh before exp).
func (c *Client) AcquireServiceToken(ctx context.Context, audience, scope string) (string, error) {
	return c.AcquireServiceTokenForTenant(ctx, audience, scope, "")
}

// AcquireServiceTokenForTenant is AcquireServiceToken for a service account that
// is also a MEMBER of an organisation and is acting for it: naming the
// organisation is what makes the authority resolve that membership and put it in
// the token, and a resource service that scopes by organisation reads it from
// there rather than from anything in the request.
//
// An empty tenant asks for the plain service token, which carries no such claim —
// that is what every existing caller gets, unchanged.
//
// THE ORGANISATION IS PART OF THE CACHE KEY, and that is the whole reason this is
// a separate method rather than a field on the client. One service commonly acts
// for many organisations — a single edge serving every tenant is the ordinary
// shape — so a cache keyed only on (audience, scope) would hand a token minted
// for one organisation to a call meant for another, and the callee would honour
// it. The marker below cannot occur inside an audience or a scope, so a tenanted
// and an untenanted key can never collide.
func (c *Client) AcquireServiceTokenForTenant(ctx context.Context, audience, scope, tenant string) (string, error) {
	key := audience + "|" + scope
	if tenant != "" {
		key += "|tenant=" + tenant
	}

	if tok, ok := c.cached(key); ok {
		return tok, nil
	}

	tok, ttl, err := c.requestServiceToken(ctx, audience, scope, tenant)
	if err != nil {
		return "", err
	}

	c.store(key, &cachedToken{token: tok, exp: time.Now().Add(ttl)})

	return tok, nil
}

// AcquireDelegatedToken returns a DPoP-bound token that acts on behalf of the
// end user toward the target audience + scope, minting one via RFC 8693 token
// exchange (presenting subjectToken) if none is cached or the cached one is
// near expiry.
//
// Tokens are cached per (audience, scope, subject token): the key holds a
// SHA-256 fingerprint of the subject token itself, never the person alone. An
// exchanged token carries what its subject token carried — the organisation it
// was minted for, the sign-in method, the assurance level — so a token
// exchanged for one subject token is never handed out for another, even when
// both name the same person: after switching organisation, or after signing in
// again more strongly, the person presents a new subject token and gets a new
// exchange. Keying on the whole token means no claim has to be remembered in
// the key.
//
// A cached token is never reused past the subject token's own expiry, even
// when the authority minted it to live longer: a subject token that has expired
// no longer speaks for anyone. When that expiry cannot be read, the exchanged
// token is not cached at all.
//
// subjectSub is not part of the key; the subject token already names the user.
func (c *Client) AcquireDelegatedToken(ctx context.Context, audience, scope, subjectSub, subjectToken string) (string, error) {
	fingerprint := sha256.Sum256([]byte(subjectToken))
	key := "obo|" + audience + "|" + scope + "|" + hex.EncodeToString(fingerprint[:])

	if tok, ok := c.cached(key); ok {
		return tok, nil
	}

	tok, ttl, err := c.requestDelegatedToken(ctx, audience, scope, subjectToken)
	if err != nil {
		return "", err
	}

	if notAfter, ok := subjectTokenExpiry(subjectToken); ok {
		c.store(key, &cachedToken{token: tok, exp: time.Now().Add(ttl), notAfter: notAfter})
	}

	return tok, nil
}

// ExchangeDelegatedToken exchanges subjectToken for a token toward audience
// asking scope, as AcquireDelegatedToken does, but asks the authority every time
// and keeps nothing: for a subject token the authority may stop exchanging while
// it is still within its lifetime (an AI app's connection signed out), where a
// token kept from an earlier answer would outlive that decision. A refusal is an
// *Error, as on every lane.
func (c *Client) ExchangeDelegatedToken(ctx context.Context, audience, scope, subjectToken string) (string, error) {
	tok, _, err := c.requestDelegatedToken(ctx, audience, scope, subjectToken)
	if err != nil {
		return "", err
	}

	return tok, nil
}

// subjectTokenExpiry reads the expiry a subject token states. The signature is
// not checked, and need not be: the value only shortens how long a token
// already exchanged for it is reused, never grants anything, and it is read from
// the very bytes the cache key fingerprints, so a different expiry is a
// different key. The authority checked the token, expiry included, when it
// agreed to exchange it.
func subjectTokenExpiry(subjectToken string) (time.Time, bool) {
	var rc jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(subjectToken, &rc); err != nil || rc.ExpiresAt == nil {
		return time.Time{}, false
	}

	return rc.ExpiresAt.Time, true
}

// cached returns the token stored under key while it may still be served.
func (c *Client) cached(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if t, ok := c.tokens[key]; ok && t.servable(time.Now(), c.cfg.ServiceTokenEarlyRefresh) {
		return t.token, true
	}

	return "", false
}

// store keeps t under key if it may be served at all, and removes every entry
// that no longer may. Delegated entries are keyed per subject token, and each
// renewed subject token is a new key, so without the sweep the cache would grow
// for as long as the process runs.
func (c *Client) store(key string, t *cachedToken) {
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	for k, e := range c.tokens {
		if !e.servable(now, c.cfg.ServiceTokenEarlyRefresh) {
			delete(c.tokens, k)
		}
	}

	if t.servable(now, c.cfg.ServiceTokenEarlyRefresh) {
		c.tokens[key] = t
	}
}

// requestServiceToken performs the client-credentials hop against the auth
// service /token endpoint, handling the DPoP-Nonce challenge transparently.
//
// A non-empty tenant names the organisation this client is acting for. It is sent
// only when there is one: an empty value would be a request to act for an
// organisation called "", which is not the same thing as not naming one.
func (c *Client) requestServiceToken(ctx context.Context, audience, scope, tenant string) (string, time.Duration, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", c.cfg.ServiceClientID)
	form.Set("client_secret", c.cfg.ServiceClientSecret)
	form.Set("audience", audience)
	if scope != "" {
		form.Set("scope", scope)
	}
	if tenant != "" {
		form.Set("tenant", tenant)
	}

	return c.postTokenForm(ctx, form)
}

// requestDelegatedToken performs the RFC 8693 token-exchange hop: this service
// (authenticating with its own client credentials + DPoP key) exchanges the
// presented user subject token for a token that acts on the user's behalf
// toward the audience.
func (c *Client) requestDelegatedToken(ctx context.Context, audience, scope, subjectToken string) (string, time.Duration, error) {
	form := url.Values{}
	form.Set("grant_type", grantTokenExchange)
	form.Set("client_id", c.cfg.ServiceClientID)
	form.Set("client_secret", c.cfg.ServiceClientSecret)
	form.Set("audience", audience)
	form.Set("subject_token", subjectToken)
	form.Set("subject_token_type", tokenTypeAccessToken)
	if scope != "" {
		form.Set("scope", scope)
	}

	return c.postTokenForm(ctx, form)
}

// postTokenForm posts a form to the auth service /token endpoint, attaching a
// fresh DPoP proof and retrying once on a server DPoP-Nonce challenge, and
// returns the issued token + its lifetime.
func (c *Client) postTokenForm(ctx context.Context, form url.Values) (string, time.Duration, error) {
	var serverNonce string

	// net/http may read its context after the call answered; see package outbound.
	ctx, stop := outbound.Context(ctx)
	defer stop()

	for attempt := 0; attempt < 2; attempt++ {
		proof, err := dpop.GenerateProof(c.dpopKey, http.MethodPost, c.tokenURL, "", serverNonce)
		if err != nil {
			return "", 0, err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set(headerDPoP, proof)

		resp, err := c.httpc.Do(req)
		if err != nil {
			return "", 0, fmt.Errorf("auth-client: token request failed: %w", err)
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()

		// An answer that did not arrive whole is none, whatever its status said.
		if err != nil {
			return "", 0, fmt.Errorf("auth-client: token request failed: reading the answer: %w", err)
		}

		if n := resp.Header.Get(headerDPoPNonce); attempt == 0 && outbound.AsksForNonce(resp.StatusCode, n, body) {
			serverNonce = n

			continue
		}

		// The service answered, and what it answered is a decision about this
		// request — not a failure to reach it. The caller is handed both, so it
		// can say which happened instead of reporting the worse one.
		if resp.StatusCode/100 != 2 {
			return "", 0, &Error{Hop: HopToken, Status: resp.StatusCode, Body: string(body), RetryAfter: resp.Header.Get("Retry-After")}
		}

		var tr tokenResponse
		if err := json.Unmarshal(body, &tr); err != nil {
			return "", 0, fmt.Errorf("auth-client: invalid token response: %w", err)
		}

		return tr.AccessToken, time.Duration(tr.ExpiresIn) * time.Second, nil
	}

	return "", 0, fmt.Errorf("auth-client: token endpoint did not satisfy nonce challenge")
}

// GetJSON performs a DPoP-bound, service-token-authenticated GET to fullURL on
// behalf of this service, unmarshalling a JSON response into v. The DPoP-Nonce
// challenge from the target resource is handled transparently.
//
// The whole call, the token and both attempts, ends after 15 seconds, or at
// ctx's own deadline when that is sooner, with an error that answers to
// context.DeadlineExceeded. So do PostJSON and the on-behalf forms. A call that
// needs longer is made with DoServiceWithTimeout or one of its forms.
func (c *Client) GetJSON(ctx *azugo.Context, audience, scope, fullURL string, v any) error {
	if err := checkPathKept(fullURL); err != nil {
		return err
	}

	bounded, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()

	token, err := c.AcquireServiceToken(bounded, audience, scope)
	if err != nil {
		return err
	}

	body, err := c.doWithDPoP(ctx, bounded, audience, token, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}

	if len(body) > 0 && v != nil {
		return json.Unmarshal(body, v)
	}

	return nil
}

// PostJSON performs a DPoP-bound, service-token-authenticated POST of a JSON
// body to fullURL, unmarshalling a JSON response into out (may be nil).
func (c *Client) PostJSON(ctx *azugo.Context, audience, scope, fullURL string, in, out any) error {
	if err := checkPathKept(fullURL); err != nil {
		return err
	}

	reqBody, err := json.Marshal(in)
	if err != nil {
		return err
	}

	bounded, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()

	token, err := c.AcquireServiceToken(bounded, audience, scope)
	if err != nil {
		return err
	}

	body, err := c.doWithDPoP(ctx, bounded, audience, token, http.MethodPost, fullURL, reqBody)
	if err != nil {
		return err
	}

	if len(body) > 0 && out != nil {
		return json.Unmarshal(body, out)
	}

	return nil
}

// GetJSONOnBehalf is GetJSON acting on behalf of the end user (subjectSub),
// using a delegated token obtained by exchanging subjectToken (RFC 8693). The
// callee owner-filters on the user subject exactly as for a direct user call.
func (c *Client) GetJSONOnBehalf(ctx *azugo.Context, audience, scope, subjectSub, subjectToken, fullURL string, v any) error {
	if err := checkPathKept(fullURL); err != nil {
		return err
	}

	bounded, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()

	tok, err := c.AcquireDelegatedToken(bounded, audience, scope, subjectSub, subjectToken)
	if err != nil {
		return err
	}

	body, err := c.doWithDPoP(ctx, bounded, audience, tok, http.MethodGet, fullURL, nil)
	if err != nil {
		return err
	}

	if len(body) > 0 && v != nil {
		return json.Unmarshal(body, v)
	}

	return nil
}

// PostJSONOnBehalf is PostJSON acting on behalf of the end user (subjectSub),
// using a delegated token obtained by exchanging subjectToken (RFC 8693).
func (c *Client) PostJSONOnBehalf(ctx *azugo.Context, audience, scope, subjectSub, subjectToken, fullURL string, in, out any) error {
	if err := checkPathKept(fullURL); err != nil {
		return err
	}

	reqBody, err := json.Marshal(in)
	if err != nil {
		return err
	}

	bounded, cancel := context.WithTimeout(ctx, c.callTimeout)
	defer cancel()

	tok, err := c.AcquireDelegatedToken(bounded, audience, scope, subjectSub, subjectToken)
	if err != nil {
		return err
	}

	body, err := c.doWithDPoP(ctx, bounded, audience, tok, http.MethodPost, fullURL, reqBody)
	if err != nil {
		return err
	}

	if len(body) > 0 && out != nil {
		return json.Unmarshal(body, out)
	}

	return nil
}

// doWithDPoP issues the request through the framework HTTP client (preserving
// tracing/deadlines), attaching the given token and a fresh DPoP proof, and
// retries once on a resource DPoP-Nonce challenge. nonceKey scopes the cached
// resource nonce (the target audience). bounded is ctx with the deadline both
// attempts share.
func (c *Client) doWithDPoP(ctx *azugo.Context, bounded context.Context, nonceKey, token, method, fullURL string, body []byte) ([]byte, error) {
	if err := checkPathKept(fullURL); err != nil {
		return nil, err
	}

	// A copy of the client for this call: the shared one is not changed. The
	// client puts the deadline on the connection, so it ends an answer that
	// trickles as well as one that never starts.
	hc := ctx.HTTPClient().WithContext(bounded)
	method = strings.ToUpper(method)

	for attempt := 0; attempt < 2; attempt++ {
		req := hc.NewRequest()
		if err := req.SetRequestURL(fullURL); err != nil {
			hc.ReleaseRequest(req)

			return nil, err
		}

		// The proof is signed for the address the request line will carry, which
		// is not always the one that was asked for: see wireAddress.
		proof, err := dpop.GenerateProof(c.dpopKey, method, wireAddress(req.URI()), token, c.resourceNonce(nonceKey))
		if err != nil {
			hc.ReleaseRequest(req)

			return nil, err
		}
		req.Header.SetMethod(method)
		req.Header.Set(headerAuthorization, "DPoP "+token)
		req.Header.Set(headerDPoP, proof)
		// Carry the correlation id across the hop (the framework client sets
		// traceparent automatically; the correlation id is ours to attach).
		if cid := propagation.CorrelationID(ctx); cid != "" {
			req.Header.Set(propagation.HeaderCorrelationID, cid)
		}
		if body != nil {
			req.SetBodyRaw(body)
			req.Header.SetContentType("application/json")
		}

		resp := hc.NewResponse()
		derr := hc.Do(req, resp)

		status := resp.StatusCode()
		challengeNonce := string(resp.Header.Peek(headerDPoPNonce))

		// A client set to stream answers leaves the body to be read here. Read
		// by BodyUncompressed, a failed read would pass for the body.
		if derr == nil && resp.IsBodyStream() {
			var raw []byte

			raw, derr = resp.ReadBody(math.MaxInt32)
			resp.SetBodyRaw(raw)
		}

		var (
			out     []byte
			decoded error
		)

		if derr == nil {
			var respBody []byte

			respBody, decoded = decodedBody(resp.Response)
			out = append(out, respBody...)
		}

		hc.ReleaseRequest(req)
		hc.ReleaseResponse(resp)

		if derr != nil {
			return nil, pastDeadline(bounded, method, fullURL, derr)
		}

		if status == http.StatusUnauthorized && challengeNonce != "" && attempt == 0 {
			c.setResourceNonce(nonceKey, challengeNonce)

			continue
		}

		if status/100 != 2 {
			return nil, fmt.Errorf("auth-client: %s %s returned %d", method, fullURL, status)
		}

		// Only now: a refusal is told by its status, whatever its body is like.
		if decoded != nil {
			return nil, fmt.Errorf("auth-client: %s %s: reading the answer: %w", method, fullURL, decoded)
		}

		return out, nil
	}

	return nil, fmt.Errorf("auth-client: %s %s failed after nonce retry", method, fullURL)
}

// decodedBody answers resp's body with its content coding undone. An empty body
// has nothing to decode, whatever coding the answer names, and "identity" names
// none [RFC 9110 §8.4.1].
func decodedBody(resp *fasthttp.Response) ([]byte, error) {
	body := resp.Body()
	if len(body) == 0 || strings.EqualFold(string(resp.Header.ContentEncoding()), "identity") {
		return body, nil
	}

	return resp.BodyUncompressed()
}

// pastDeadline says that a call failed on its time limit, whatever the client
// reported: the connection's deadline can pass a moment before the context's,
// and then the error is the connection's own.
func pastDeadline(ctx context.Context, method, fullURL string, err error) error {
	deadline, ok := ctx.Deadline()
	if !ok || time.Now().Before(deadline) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	return fmt.Errorf("auth-client: %s %s: %w: %w", method, fullURL, context.DeadlineExceeded, err)
}

// errPathChanged is returned, before anything is sent, for an address whose path
// the HTTP client would change in structure.
var errPathChanged = errors.New("auth-client: the HTTP client would change the path of this address " +
	"(an encoded slash, a dot segment or repeated slashes), so the call is not made")

// errAddressNotAbsolute is returned, before anything is sent, for an address
// that does not name a scheme and a host.
var errAddressNotAbsolute = errors.New("auth-client: the address has no scheme and host, so the call is not made")

// checkPathKept returns errPathChanged when the framework's HTTP client would
// write a path that is not the one fullURL names, and nil when the only
// differences are in how characters are escaped. It reads the address the way
// the client does (the URI is parsed from the same string, and the request line
// is built from its path).
//
// The client decodes the path, merges repeated slashes, resolves dot segments and
// writes it again. Signing what it writes is right for a difference of spelling
// (a parenthesis as %28), and wrong for a difference of structure: an encoded
// slash would become a separator, and ".." or "." would be resolved, so the call
// would reach a route the caller never addressed, with a proof that names it.
// Such a call is refused here, before a token or a nonce is spent.
//
// The client also writes some escapes back as the plain character they stand
// for: the letters, digits and the unreserved signs (%41, %2D, %2E, %5F, %7E),
// and $ & + , : ; = @ (%24 %26 %2B %2C %3A %3B %3D %40). The service routes on the
// path as it arrives, so "project%2Dcounts" would reach the route of
// "project-counts" and not the one that takes a value. An address holding such an
// escape is refused too (escapesWrittenPlain). What stays allowed is the reverse:
// a character the caller wrote raw that the client escapes, like ( sent as %28.
// A caller that needs such a value in a path uses the helpers that send over
// net/http (DoService and the like), which send the path as written.
//
// An address with no scheme and host is refused as well: the client would join
// it to a base URL, resolving dots and escaping a question mark, after this check.
func checkPathKept(fullURL string) error {
	if !strings.Contains(fullURL, "://") {
		return errAddressNotAbsolute
	}

	var u fasthttp.URI

	if err := u.Parse(nil, []byte(fullURL)); err != nil {
		return err
	}

	asked := string(u.PathOriginal())
	wire, _, _ := strings.Cut(string(u.RequestURI()), "?")

	if !samePieces(asked, wire) || escapesWrittenPlain(asked) {
		return errPathChanged
	}

	return nil
}

// writtenPlain says, for each byte, whether the framework's HTTP client writes it
// in a path as itself. It is measured on the client's own URI code, not copied
// from a table, so it follows the version in use.
var writtenPlain = sync.OnceValue(func() [256]bool {
	var table [256]bool

	for c := range 256 {
		if c == '%' {
			continue
		}

		probe := "/a" + string([]byte{byte(c)}) + "a"

		var u fasthttp.URI

		u.SetPath(probe)

		table[c] = string(u.RequestURI()) == probe
	}

	return table
})

// escapesWrittenPlain reports whether a path holds an escape of a byte that the
// client writes as itself.
func escapesWrittenPlain(path string) bool {
	plain := writtenPlain()

	for i := 0; i+2 < len(path); i++ {
		if path[i] != '%' {
			continue
		}

		v, err := strconv.ParseUint(path[i+1:i+3], 16, 8)
		if err != nil {
			continue
		}

		if plain[v] {
			return true
		}

		i += 2
	}

	return false
}

// samePieces reports whether two paths, split on "/" as written and each piece
// decoded once, are the same list of pieces. A piece that cannot be decoded
// makes them differ. An empty path is the root.
func samePieces(asked, wire string) bool {
	a, ok := decodedPieces(asked)
	if !ok {
		return false
	}

	w, ok := decodedPieces(wire)
	if !ok {
		return false
	}

	return slices.Equal(a, w)
}

func decodedPieces(path string) ([]string, bool) {
	if path == "" {
		path = "/"
	}

	pieces := strings.Split(path, "/")

	for i, piece := range pieces {
		decoded, err := url.PathUnescape(piece)
		if err != nil {
			return nil, false
		}

		pieces[i] = decoded
	}

	return pieces, true
}

// wireAddress returns the address a request to u is written with, without its
// query: the scheme, the host and the path in the form the framework's HTTP
// client puts on the request line. That client reads the path, decodes it,
// merges repeated slashes, resolves dot segments and writes it again, escaping
// more characters than a Go URL does (the brackets and parentheses, among
// others) and leaving an encoded slash as a slash; it is not set to send the
// path as given, and the client it belongs to is not this library's to change.
// A service compares the proof with the path as it arrived, so the proof is
// signed for this form and not for the one the caller wrote. The signed form
// assumes the client's default normalising and no hook that changes the request
// after it is signed; a client that differs sends another path than the one
// signed, and the service refuses the call (it fails closed).
func wireAddress(u *fasthttp.URI) string {
	path, _, _ := strings.Cut(string(u.RequestURI()), "?")

	return string(u.Scheme()) + "://" + string(u.Host()) + path
}

func (c *Client) resourceNonce(audience string) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.nonces[audience]
}

func (c *Client) setResourceNonce(audience, nonce string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.nonces[audience] = nonce
}
