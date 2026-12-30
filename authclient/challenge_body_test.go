package authclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gmb-lib/go-authbyte/claims"
	"github.com/gmb-lib/go-authbyte/dpop"
	"github.com/gmb-lib/go-authbyte/nonce"

	"azugo.io/azugo"
	"azugo.io/core/validation"
	"github.com/go-quicktest/qt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/viper"
)

// These tests run the library's own inbound middleware and the library's own
// outbound client against each other over a real loopback listener, served by
// a real azugo application and so by the real fasthttp server with request
// body streaming on. A stand-in server would not do: what is under test is how
// that server treats a request body the handler chain has not read.

const (
	// kib is one kibibyte; the web server gives up on a connection when more than
	// 256 of them of a request body are left unread after the answer is written.
	kib = 1024
	mib = 1024 * kib

	// bodyTestAudience is the audience the inbound side serves and the outbound
	// side names for its resource nonce.
	bodyTestAudience = "svc:test"
)

// bodyCall is what the handler behind the middleware saw of one request.
type bodyCall struct {
	length int64
	sum    [sha256.Size]byte
}

// bodyServer is a loopback web server with the library's middleware in front of
// a handler that reads the whole request body, together with the two clients
// that talk to it.
type bodyServer struct {
	// baseURL is the server's address, without a trailing slash.
	baseURL string
	issuer  *issuerStub
	// inbound is the library client whose middleware guards the routes.
	inbound *Client
	// caller is the library client that makes the calls.
	caller *Client
	// exchanges records what the caller's transport saw, in order.
	exchanges *recordingTransport

	// started counts every run of the handler, whether or not it read the body to
	// its end.
	started atomic.Int32

	// arrived counts every request the application received, except calls to the
	// relay route, whether or not a route answered it.
	arrived atomic.Int32

	mu   sync.Mutex
	read []bodyCall
	// items is the route parameter each run of the items handler received, as it
	// arrived.
	items []string
	// queries is the query string each of those runs received.
	queries []string
	// relayToken is the token the relay route presents.
	relayToken string
}

// newBodyServer starts the server. mutate, when given, changes the inbound
// client's configuration after the library's defaults are applied.
func newBodyServer(t *testing.T, mutate func(*Configuration)) *bodyServer {
	t.Helper()

	return newBodyServerTrusting(t, mutate, "")
}

// newBodyServerTrusting starts the same server with the proxies it trusts set
// to trusted, a ";"-separated list of addresses. Empty leaves the test
// application's own setting, which trusts every sender.
func newBodyServerTrusting(t *testing.T, mutate func(*Configuration), trusted string) *bodyServer {
	t.Helper()

	return newBodyServerWith(t, mutate, trusted)
}

// newBodyServerWith is newBodyServerTrusting that can also run the given
// middleware before everything else, as a service runs the framework's
// real-address middleware.
func newBodyServerWith(t *testing.T, mutate func(*Configuration), trusted string, first ...azugo.RequestHandlerFunc) *bodyServer {
	t.Helper()

	issuer := newIssuerStub(t)

	cfg := loadBodyTestConfig(t, issuer.srv.URL)
	if mutate != nil {
		mutate(cfg)
	}

	inbound, err := New(cfg)
	qt.Assert(t, qt.IsNil(err))

	s := &bodyServer{issuer: issuer, inbound: inbound, caller: newTestClient(t, issuer.srv.URL)}

	// Record every exchange the caller has with the server. Whether a refusal
	// leaves the connection open is what tells a body that was read from one that
	// was not, and the transport is the only place that shows it.
	s.exchanges = &recordingTransport{next: s.caller.httpc.Transport}
	s.caller.httpc.Transport = s.exchanges

	// Room for the largest body any test sends.
	t.Setenv("SERVER_MAX_REQUEST_BODY_SIZE", strconv.Itoa(32*mib))

	// The framework reads its listen address from the environment when its
	// configuration is loaded. Port 0 cannot be asked for there, so a free port is
	// found first and handed over.
	port := freeLoopbackPort(t)
	s.baseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	t.Setenv("SERVER_URLS", s.baseURL)

	// The test application trusts every sender until told otherwise, and starting
	// it does not read REVERSE_PROXY_TRUSTED_IPS, so a list is applied to the
	// router's options directly.
	app := azugo.NewTestApp()

	if trusted != "" {
		app.RouterOptions().Proxy.Clear()

		for _, addr := range strings.Split(trusted, ";") {
			app.RouterOptions().Proxy.Add(addr)
		}
	}

	if len(first) > 0 {
		// The headers the framework's real-address middleware reads the client's
		// address from, as its own configuration sets them.
		app.RouterOptions().Proxy.TrustedHeaders = []string{"X-Real-IP", "X-Forwarded-For"}
		app.UsePriority(first...)
	}

	// Count every request that reaches the application, other than the relay's
	// own, whether or not a route answers it.
	app.Use(func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			if ctx.Path() != "/relay" {
				s.arrived.Add(1)
			}

			next(ctx)
		}
	})

	api := app.Group("/api")
	api.Use(inbound.Authenticate())
	api.Post("/upload", s.handle)
	api.Get("/ping", s.handle)
	api.Get("/items/{id}", s.item)
	api.Get("/items/{id}/{more}", s.item)
	api.Get("/wild/{path:*}", s.wild)

	// The same handler behind the middleware that lets anonymous callers through.
	optional := app.Group("/optional")
	optional.Use(inbound.TryAuthenticate())
	optional.Post("/upload", s.handle)
	optional.Get("/items/{id}", s.item)

	// The root, behind the middleware, and a route that makes an outbound call
	// with the library's own client to the address it is given.
	app.Get("/", inbound.Authenticate()(s.item))
	app.Get("/relay", s.relay)

	go func() {
		_ = app.App.Start()
	}()

	waitForListener(t, fmt.Sprintf("127.0.0.1:%d", port))

	t.Cleanup(func() {
		s.caller.httpc.CloseIdleConnections()
		http.DefaultTransport.(*http.Transport).CloseIdleConnections()
		app.Stop()
	})

	return s
}

// handle reads the whole request body and notes how much of it there was.
func (s *bodyServer) handle(ctx *azugo.Context) {
	s.started.Add(1)

	sum := sha256.New()

	n, err := ctx.Body.WriteTo(sum)
	if err != nil {
		ctx.Error(err)

		return
	}

	call := bodyCall{length: n}
	copy(call.sum[:], sum.Sum(nil))

	s.mu.Lock()
	s.read = append(s.read, call)
	s.mu.Unlock()

	ctx.Text("ok")
}

// item notes the path parameters it was given, joined by a slash, and counts as
// a run of the handler.
func (s *bodyServer) item(ctx *azugo.Context) {
	s.started.Add(1)

	got := ctx.Params.String("id")
	if ctx.Params.Has("more") {
		got += "/" + ctx.Params.String("more")
	}

	s.mu.Lock()
	s.items = append(s.items, got)
	s.queries = append(s.queries, string(ctx.Request().URI().QueryString()))
	s.mu.Unlock()

	ctx.Text("ok")
}

// wild notes the rest of the path a catch-all route matched, and counts as a run
// of the handler.
func (s *bodyServer) wild(ctx *azugo.Context) {
	s.started.Add(1)

	s.mu.Lock()
	s.items = append(s.items, ctx.Params.String("path"))
	s.queries = append(s.queries, "")
	s.mu.Unlock()

	ctx.Text("ok")
}

func (s *bodyServer) lastQuery() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.queries) == 0 {
		return ""
	}

	return s.queries[len(s.queries)-1]
}

// relay makes a GET to the address in the query parameter "u" with the library's
// outbound client, presenting the relay token, and answers 200 when that call
// succeeded and 502 when it did not.
func (s *bodyServer) relay(ctx *azugo.Context) {
	target, err := ctx.Query.String("u")
	if err != nil {
		ctx.Error(err)

		return
	}

	s.mu.Lock()
	token := s.relayToken
	s.mu.Unlock()

	if _, err := s.caller.doWithDPoP(ctx, ctx, bodyTestAudience, token, http.MethodGet, target, nil); err != nil {
		ctx.StatusCode(http.StatusBadGateway)
		ctx.Text(err.Error())

		return
	}

	ctx.Text("ok")
}

func (s *bodyServer) setRelayToken(token string) {
	s.mu.Lock()
	s.relayToken = token
	s.mu.Unlock()
}

func (s *bodyServer) itemCalls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.items...)
}

func (s *bodyServer) readCalls() []bodyCall {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]bodyCall(nil), s.read...)
}

// token mints a token the inbound side accepts, bound to the caller's own proof
// key.
func (s *bodyServer) token(t *testing.T) string {
	t.Helper()

	return signBodyTestToken(t, s.issuer.key, s.issuer.srv.URL, s.caller.Thumbprint())
}

// call sends one request with the library's own client, which holds no
// resource nonce unless the test has stored one.
func (s *bodyServer) call(t *testing.T, method, path string, body []byte) (*BackgroundResponse, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	hdr := http.Header{"Content-Type": []string{"application/octet-stream"}}

	return s.caller.DoWithToken(ctx, bodyTestAudience, s.token(t), method, s.baseURL+path, hdr, body)
}

// loadBodyTestConfig builds the inbound configuration the way a service gets it:
// the library's own defaults, with only the issuer and the audience given.
func loadBodyTestConfig(t *testing.T, issuerURL string) *Configuration {
	t.Helper()

	cfg := unmarshalBodyTestConfig(t, issuerURL)
	qt.Assert(t, qt.IsNil(cfg.Validate(validation.New())))

	return cfg
}

// unmarshalBodyTestConfig fills a configuration from the library's defaults and
// the environment, as a service does: the section is bound under a key of the
// service's own configuration and the whole is unmarshalled. Unmarshalling the
// section alone would not do, because a value set on the section would hide its
// defaults.
func unmarshalBodyTestConfig(t *testing.T, issuerURL string) *Configuration {
	t.Helper()

	var whole struct {
		Auth *Configuration `mapstructure:"auth"`
	}

	whole.Auth = &Configuration{}

	v := viper.New()
	whole.Auth.Bind("auth", v)
	v.Set("auth.issuer_url", issuerURL)
	v.Set("auth.service_audience", bodyTestAudience)

	qt.Assert(t, qt.IsNil(v.Unmarshal(&whole)))

	return whole.Auth
}

// signBodyTestToken signs a token for the test audience with key, bound to the
// proof key with thumbprint jkt.
func signBodyTestToken(t *testing.T, key *ecdsa.PrivateKey, issuer, jkt string) string {
	t.Helper()

	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims.Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   "sub:person",
			Audience:  jwt.ClaimStrings{bodyTestAudience},
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
		Confirmation: &claims.Confirmation{JKT: jkt},
	})
	tok.Header["kid"] = "k1"
	tok.Header["typ"] = "at+jwt"

	signed, err := tok.SignedString(key)
	qt.Assert(t, qt.IsNil(err))

	return signed
}

// unacceptableNonce returns a well-formed nonce that the inbound side does not
// accept: it was issued by another issuer, so its MAC does not verify. The
// middleware does not tell a nonce that has run out from one that fails
// verification: both earn a fresh challenge (validate in client.go), so this is
// answered the same way as an old nonce. Nonce ages are kept in whole seconds,
// so making a real one run out inside a test would take a wait of seconds.
func unacceptableNonce(t *testing.T) string {
	t.Helper()

	other, err := nonce.New(time.Minute)
	qt.Assert(t, qt.IsNil(err))

	return other.Issue()
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	qt.Assert(t, qt.IsNil(err))

	port := ln.Addr().(*net.TCPAddr).Port
	qt.Assert(t, qt.IsNil(ln.Close()))

	return port
}

// waitForListener returns once addr accepts connections, polling in short steps.
func waitForListener(t *testing.T, addr string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()

			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	t.Fatalf("the server did not start listening on %s", addr)
}

// patternBody returns n bytes that are not all alike, so that a body cut short
// or mixed up shows in its digest.
func patternBody(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i>>8)
	}

	return b
}

func succeeded(res *BackgroundResponse, err error) bool {
	return err == nil && res != nil && res.StatusCode >= 200 && res.StatusCode < 300
}

// exchange is one request the caller made and what came back: an answer, or the
// error that took its place.
type exchange struct {
	status int
	// nonce is whether the answer offered a DPoP-Nonce.
	nonce bool
	// closes is whether the server announced that it would close the connection
	// after the answer.
	closes bool
	err    error
}

// recordingTransport keeps an exchange for every request that passes through it.
type recordingTransport struct {
	next http.RoundTripper

	mu  sync.Mutex
	log []exchange
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.next.RoundTrip(req)

	ex := exchange{err: err}
	if resp != nil {
		ex.status = resp.StatusCode
		ex.nonce = resp.Header.Get(headerDPoPNonce) != ""
		ex.closes = resp.Close
	}

	r.mu.Lock()
	r.log = append(r.log, ex)
	r.mu.Unlock()

	return resp, err
}

func (r *recordingTransport) all() []exchange {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]exchange(nil), r.log...)
}

// challengeKeptOpen reports whether the first exchange was a nonce challenge
// answered on a connection the server keeps open, which it does only when it has
// read the request body to its end or the body was small.
func challengeKeptOpen(ex exchange) bool {
	return ex.err == nil && ex.status == http.StatusUnauthorized && ex.nonce && !ex.closes
}

// requireBodyReceivedOnce checks that the call went through in two exchanges, a
// challenge on a connection kept open and then the answer, that the handler ran
// exactly once, and that it read exactly the bytes that were sent.
func requireBodyReceivedOnce(t *testing.T, s *bodyServer, res *BackgroundResponse, err error, sent []byte) {
	t.Helper()

	exch := s.exchanges.all()
	qt.Assert(t, qt.HasLen(exch, 2), qt.Commentf("exchanges: %+v", exch))
	qt.Check(t, qt.IsTrue(challengeKeptOpen(exch[0])), qt.Commentf("first exchange: %+v", exch[0]))
	qt.Check(t, qt.IsNil(exch[1].err))
	qt.Check(t, qt.IsTrue(exch[1].status >= 200 && exch[1].status < 300), qt.Commentf("second exchange: %+v", exch[1]))

	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(succeeded(res, err)), qt.Commentf("status %d", res.StatusCode))
	qt.Check(t, qt.Equals(s.started.Load(), int32(1)))

	got := s.readCalls()
	qt.Assert(t, qt.HasLen(got, 1))
	qt.Check(t, qt.Equals(got[0].length, int64(len(sent))))
	qt.Check(t, qt.Equals(got[0].sum, sha256.Sum256(sent)))
}

// A caller that holds no nonce is challenged and answers the challenge. That
// must work for a body of any size the service takes, not only for one the web
// server happens to discard unread.
func TestAMegabyteBodyWithNoNonceIsAnsweredAfterTheChallenge(t *testing.T) {
	s := newBodyServer(t, nil)
	body := patternBody(mib)

	res, err := s.call(t, http.MethodPost, "/api/upload", body)

	requireBodyReceivedOnce(t, s, res, err, body)
}

// A nonce the server does not accept, as one it no longer accepts, is answered
// like no nonce at all.
func TestAMegabyteBodyWithAnUnacceptableNonceIsAnsweredAfterTheChallenge(t *testing.T) {
	s := newBodyServer(t, nil)
	s.caller.setResourceNonce(bodyTestAudience, unacceptableNonce(t))
	body := patternBody(mib)

	res, err := s.call(t, http.MethodPost, "/api/upload", body)

	requireBodyReceivedOnce(t, s, res, err, body)
}

// The web server leaves up to 256 KiB of an unread request body on the wire and
// keeps the connection; past that it closes the connection. Bodies on either
// side of that size must both get through.
func TestBodiesOnEitherSideOfTheWebServersUnreadLimitGetThrough(t *testing.T) {
	for name, size := range map[string]int{
		"just under 256 KiB": 255 * kib,
		"just over 256 KiB":  257 * kib,
	} {
		t.Run(name, func(t *testing.T) {
			s := newBodyServer(t, nil)
			body := patternBody(size)

			res, err := s.call(t, http.MethodPost, "/api/upload", body)

			requireBodyReceivedOnce(t, s, res, err, body)
		})
	}
}

// A small body is read by the web server before the handler chain runs, so the
// challenge must work as it always has.
func TestASmallBodyWithNoNonceIsAnsweredAfterTheChallenge(t *testing.T) {
	s := newBodyServer(t, nil)
	body := patternBody(300)

	res, err := s.call(t, http.MethodPost, "/api/upload", body)

	requireBodyReceivedOnce(t, s, res, err, body)
}

// A request that has no body is challenged and answered as well.
func TestARequestWithoutABodyIsAnsweredAfterTheChallenge(t *testing.T) {
	s := newBodyServer(t, nil)

	res, err := s.call(t, http.MethodGet, "/api/ping", nil)

	requireBodyReceivedOnce(t, s, res, err, nil)
}

// An upload near a realistic size limit is answered after the challenge too,
// whatever the web server would otherwise leave on the wire.
func TestATwentyFourMegabyteUploadWithNoNonceIsAnsweredAfterTheChallenge(t *testing.T) {
	s := newBodyServer(t, nil)
	body := patternBody(24 * mib)

	res, err := s.call(t, http.MethodPost, "/api/upload", body)

	requireBodyReceivedOnce(t, s, res, err, body)
}

// rawPost sends body with the plain HTTP client, with the given extra headers
// and with no help from the library's client, so that what the server did with a
// request it refused can be seen as it is.
func rawPost(t *testing.T, url string, body []byte, header http.Header) (*http.Response, error) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	qt.Assert(t, qt.IsNil(err))
	req.Header.Set("Content-Type", "application/octet-stream")

	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}

	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)

	return (&http.Client{Transport: tr}).Do(req)
}

// requireRefusedUnread checks the outcome of a request the server refused for a
// reason other than a missing nonce: no handler ran, no nonce was offered, and
// the body was left unread.
//
// A body left unread cannot be told from a count of bytes the client managed to
// send: on a loopback connection the kernel's buffers may swallow a whole
// megabyte with nobody reading. It shows instead in what the web server does
// with the connection. When it has read the body to its end, it keeps the
// connection open for the next request. When more than 256 KiB are still
// unread, it answers with "Connection: close" or drops the connection before
// the answer is read, and the client then sees either a closing answer or a
// transport error. So the check holds only if the body was not drained.
func requireRefusedUnread(t *testing.T, s *bodyServer, res *http.Response, err error) {
	t.Helper()

	qt.Check(t, qt.Equals(s.started.Load(), int32(0)))

	if err != nil {
		// Cut off while still sending: the body was certainly not read to its end.
		return
	}

	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, res.Body)

	qt.Check(t, qt.Equals(res.StatusCode, http.StatusUnauthorized))
	qt.Check(t, qt.Equals(res.Header.Get(headerDPoPNonce), ""))
	qt.Check(t, qt.IsFalse(strings.Contains(res.Header.Get(headerWWWAuth), "use_dpop_nonce")))
	qt.Check(t, qt.IsTrue(res.Close), qt.Commentf("the connection was kept open, so the body was read to its end"))
}

// With no token at all there is nobody to be kind to: the refusal is not a
// nonce challenge and the body is not read.
func TestARequestWithNoTokenIsRefusedWithItsBodyUnread(t *testing.T) {
	s := newBodyServer(t, nil)

	res, err := rawPost(t, s.baseURL+"/api/upload", patternBody(mib), nil)

	requireRefusedUnread(t, s, res, err)
}

// A token signed with a key the issuer does not publish is refused outright,
// not challenged, and its body is not read.
func TestARequestWithATokenThatDoesNotVerifyIsRefusedWithItsBodyUnread(t *testing.T) {
	s := newBodyServer(t, nil)
	url := s.baseURL + "/api/upload"

	rogue, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))

	token := signBodyTestToken(t, rogue, s.issuer.srv.URL, s.caller.Thumbprint())
	proof, err := dpop.GenerateProof(s.caller.dpopKey, http.MethodPost, url, token, "")
	qt.Assert(t, qt.IsNil(err))

	res, err := rawPost(t, url, patternBody(mib), http.Header{
		headerAuthorization: []string{"DPoP " + token},
		headerDPoP:          []string{proof},
	})

	requireRefusedUnread(t, s, res, err)
}

// A request that is let through when anonymous is challenged like any other when
// it carries a token, and the body is read first.
func TestAMegabyteBodyBehindTheOptionalMiddlewareIsAnsweredAfterTheChallenge(t *testing.T) {
	s := newBodyServer(t, nil)
	body := patternBody(mib)

	res, err := s.call(t, http.MethodPost, "/optional/upload", body)

	requireBodyReceivedOnce(t, s, res, err, body)
}

// postWithForeignProofKey sends a body with a genuine token and a proof that
// verifies but is signed by a key the token is not bound to, with no nonce: what
// a holder of someone else's token can make.
func postWithForeignProofKey(t *testing.T, s *bodyServer, size int) (*http.Response, error) {
	t.Helper()

	url := s.baseURL + "/api/upload"
	token := s.token(t)

	foreign, err := dpop.GenerateKey()
	qt.Assert(t, qt.IsNil(err))

	proof, err := dpop.GenerateProof(foreign, http.MethodPost, url, token, "")
	qt.Assert(t, qt.IsNil(err))

	return rawPost(t, url, patternBody(size), http.Header{
		headerAuthorization: []string{"DPoP " + token},
		headerDPoP:          []string{proof},
	})
}

// Whoever holds a token without its key is refused, not challenged: the
// challenge, and the reading of the body that goes with it, is for a caller who
// has shown the key.
func TestAMegabyteBodyWithAProofOfAnotherKeyIsRefusedWithItsBodyUnread(t *testing.T) {
	s := newBodyServer(t, nil)

	res, err := postWithForeignProofKey(t, s, mib)

	requireRefusedUnread(t, s, res, err)
}

// The order is the same for a small body, where nothing is at stake in reading
// it: a proof of another key is refused before it can be challenged.
func TestASmallBodyWithAProofOfAnotherKeyIsRefusedNotChallenged(t *testing.T) {
	s := newBodyServer(t, nil)

	res, err := postWithForeignProofKey(t, s, 300)
	qt.Assert(t, qt.IsNil(err))

	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, res.Body)

	qt.Check(t, qt.Equals(res.StatusCode, http.StatusUnauthorized))
	qt.Check(t, qt.Equals(res.Header.Get(headerDPoPNonce), ""))
	qt.Check(t, qt.IsFalse(strings.Contains(res.Header.Get(headerWWWAuth), "use_dpop_nonce")))
	qt.Check(t, qt.Equals(s.started.Load(), int32(0)))
}

// A genuine token with a proof that does not verify is refused outright, not
// challenged, and its body is not read.
func TestARequestWithAProofThatDoesNotVerifyIsRefusedWithItsBodyUnread(t *testing.T) {
	s := newBodyServer(t, nil)

	res, err := rawPost(t, s.baseURL+"/api/upload", patternBody(mib), http.Header{
		headerAuthorization: []string{"DPoP " + s.token(t)},
		headerDPoP:          []string{"not-a-proof"},
	})

	requireRefusedUnread(t, s, res, err)
}
