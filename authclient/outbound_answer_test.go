package authclient

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/dpop"
)

// partToken answers the token endpoint with status, the headers and the start of
// a body. It then stalls until the client leaves, or with stall unset breaks the
// answer off.
func partToken(t *testing.T, status int, stall bool) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)

		w.Header().Set("Content-Length", "100")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"access_token":`))
		w.(http.Flusher).Flush()

		if stall {
			pause(r, hangFor)
		}
	}))
	t.Cleanup(srv.Close)

	return srv
}

// A token answer that does not arrive whole is a failure to get an answer,
// whatever its status said: on the time limit it says so, and it is never read
// as a refusal or as a broken token.
func TestATokenAnswerThatStopsPartWayIsNotAnAnswer(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusInternalServerError} {
		for name, stall := range map[string]bool{"stalled": true, "broken off": false} {
			t.Run(strconv.Itoa(status)+" "+name, func(t *testing.T) {
				srv := partToken(t, status, stall)
				c := newTestClient(t, srv.URL)

				if stall {
					c.callTimeout = 200 * time.Millisecond
				}

				for callName, call := range jsonCalls(c, srv.URL+"/x") {
					served(t, startApp(t), func(ctx *azugo.Context) {
						began := time.Now()
						err := call(ctx, nil)

						if stall {
							requireTimeLimit(t, err, time.Since(began))

							return
						}

						var refused *Error
						qt.Check(t, qt.IsFalse(errors.As(err, &refused)), qt.Commentf("%s", callName))
						qt.Check(t, qt.IsTrue(errors.Is(err, io.ErrUnexpectedEOF)), qt.Commentf("%s: %v", callName, err))
					})
				}
			})
		}
	}
}

func gzipped(t *testing.T, s string) []byte {
	t.Helper()

	var b bytes.Buffer

	w := gzip.NewWriter(&b)
	_, err := w.Write([]byte(s))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(w.Close()))

	return b.Bytes()
}

// An answer that cannot be decoded is an error, never a success with nothing
// filled in. An empty body is no answer to decode, and a refusal is still told
// by its status.
func TestAnAnswerThatCannotBeDecodedIsAnError(t *testing.T) {
	const doc = `{"v":"a"}`

	whole := gzipped(t, doc)

	for name, tc := range map[string]struct {
		status   int
		encoding string
		body     []byte
		want     string
		fails    string
	}{
		"gzip":             {status: 200, encoding: "gzip", body: whole, want: "a"},
		"identity":         {status: 200, encoding: "identity", body: []byte(doc), want: "a"},
		"unknown encoding": {status: 200, encoding: "x-made-up", body: []byte(doc), fails: `.*reading the answer: .*`},
		"not gzip":         {status: 200, encoding: "gzip", body: []byte(doc), fails: `.*reading the answer: .*`},
		"gzip cut short":   {status: 200, encoding: "gzip", body: whole[:len(whole)-6], fails: `.*reading the answer: .*`},
		"empty, unknown":   {status: 200, encoding: "x-made-up"},
		"empty, gzip":      {status: 204, encoding: "gzip"},
		"refused":          {status: 500, encoding: "x-made-up", body: []byte(doc), fails: `.* returned 500`},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := limitedServer(t, 0, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Encoding", tc.encoding)
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			})
			c := newTestClient(t, srv.URL)

			for callName, call := range jsonCalls(c, srv.URL+"/x") {
				served(t, startApp(t), func(ctx *azugo.Context) {
					var out map[string]string

					err := call(ctx, &out)
					if tc.fails != "" {
						qt.Check(t, qt.ErrorMatches(err, tc.fails), qt.Commentf("%s", callName))
					} else {
						qt.Check(t, qt.IsNil(err), qt.Commentf("%s", callName))
					}

					qt.Check(t, qt.Equals(out["v"], tc.want), qt.Commentf("%s", callName))
				})
			}
		})
	}
}

// A refused connection is told at once, not at the call's ceiling.
func TestARefusedConnectionFailsAtOnce(t *testing.T) {
	srv, _ := limitedServer(t, 0, hung)
	c := newTestClient(t, srv.URL)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	qt.Assert(t, qt.IsNil(err))

	url := "http://" + l.Addr().String() + "/x"
	qt.Assert(t, qt.IsNil(l.Close()))

	for name, call := range jsonCalls(c, url) {
		served(t, startApp(t), func(ctx *azugo.Context) {
			began := time.Now()
			err := call(ctx, nil)
			took := time.Since(began)

			qt.Check(t, qt.IsNotNil(err), qt.Commentf("%s", name))
			qt.Check(t, qt.IsFalse(errors.Is(err, context.DeadlineExceeded)), qt.Commentf("%s: %v", name, err))
			qt.Check(t, qt.IsTrue(took < time.Second), qt.Commentf("%s took %s", name, took))
		})
	}
}

// proofFor signs a GET proof for url with the caller's key, without a nonce.
func proofFor(t *testing.T, caller *Client, url, accessToken string) string {
	t.Helper()

	proof, err := dpop.GenerateProof(caller.dpopKey, http.MethodGet, url, accessToken, "")
	qt.Assert(t, qt.IsNil(err))

	return proof
}

// The challenge keeps both its headers, once each, also behind an error handler
// that builds the answer anew, so the caller gets its nonce.
func TestTheChallengeOutlivesAnErrorHandlerThatRebuildsTheAnswer(t *testing.T) {
	issuer := newIssuerStub(t)
	gate, err := New(loadBodyTestConfig(t, issuer.srv.URL))
	qt.Assert(t, qt.IsNil(err))

	caller := newTestClient(t, issuer.srv.URL)

	for name, handler := range map[string]func(ctx *azugo.Context, err error) bool{
		"the framework's": nil,
		"one that resets the response": func(ctx *azugo.Context, _ error) bool {
			ctx.Response().Reset()
			ctx.StatusCode(fasthttp.StatusUnauthorized)

			return true
		},
		"one that writes a plain error": func(ctx *azugo.Context, _ error) bool {
			ctx.Context().Error("no", fasthttp.StatusUnauthorized)

			return true
		},
		"one that adds to what is there": func(ctx *azugo.Context, _ error) bool {
			ctx.StatusCode(fasthttp.StatusUnauthorized)
			_ = json.NewEncoder(ctx.Response().BodyWriter()).Encode("no")

			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			app := azugo.NewTestApp()
			if handler != nil {
				app.RouterOptions().ErrorHandler = handler
			}

			app.Get("/door", gate.Authenticate()(func(ctx *azugo.Context) { ctx.StatusCode(fasthttp.StatusNoContent) }))
			app.Start(t)
			t.Cleanup(app.Stop)

			token := signBodyTestToken(t, issuer.key, issuer.srv.URL, caller.Thumbprint())
			proof := proofFor(t, caller, "http://svc.test/door", token)

			tc := app.TestClient()
			resp, err := tc.Get("/door", tc.WithHost("svc.test"),
				tc.WithHeader(headerAuthorization, "DPoP "+token), tc.WithHeader(headerDPoP, proof))
			qt.Assert(t, qt.IsNil(err))

			defer fasthttp.ReleaseResponse(resp)

			qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusUnauthorized))
			qt.Check(t, qt.HasLen(resp.Header.PeekAll(headerDPoPNonce), 1))
			qt.Check(t, qt.HasLen(resp.Header.PeekAll(headerWWWAuth), 1))
			qt.Check(t, qt.Equals(string(resp.Header.Peek(headerWWWAuth)), `DPoP error="use_dpop_nonce"`))
		})
	}
}
