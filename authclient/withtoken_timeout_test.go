package authclient

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/gmb-lib/go-authbyte/dpop"
)

// after answers like then, once wait has passed.
func after(wait time.Duration, then func(http.ResponseWriter)) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		time.Sleep(wait)
		then(w)
	}
}

// The client's default ceiling is 15 seconds, and it holds for the call that
// takes none of its own: other callers rely on it.
func TestTheDefaultCeilingIsFifteenSeconds(t *testing.T) {
	c := newTestClient(t, "http://issuer.invalid")

	qt.Check(t, qt.Equals(c.httpc.Timeout, 15*time.Second))
	qt.Check(t, qt.Equals(c.httpcNoTimeout.Timeout, time.Duration(0)))
}

// An answer slower than the client's default ends the call without a timeout of
// its own, and comes to the one that brings a longer one. The default is made
// short here, so the test does not wait for the real one.
func TestDoWithTokenWithTimeoutOutlastsTheDefault(t *testing.T) {
	srv, requests := resourceStub(t, after(300*time.Millisecond, answerOK), after(300*time.Millisecond, answerOK))
	c := newTestClient(t, srv.URL)
	c.httpc.Timeout = 50 * time.Millisecond
	url := srv.URL + "/slow"

	_, err := c.DoWithToken(context.Background(), "svc:api", "held-token", http.MethodGet, url, nil, nil)
	qt.Assert(t, qt.IsNotNil(err), qt.Commentf("the default must still end a slow call"))

	res, err := c.DoWithTokenWithTimeout(context.Background(), 5*time.Second, "svc:api", "held-token", http.MethodPost, url,
		http.Header{"X-Given": {"kept"}}, []byte(`{}`))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusOK))
	qt.Check(t, qt.Equals(string(res.Body), `{"ok":true}`))

	got := requests()
	qt.Assert(t, qt.HasLen(got, 2))
	qt.Check(t, qt.Equals(got[1].authorization, "DPoP held-token"))
	qt.Check(t, qt.Equals(got[1].body, `{}`))
	proof, err := dpop.Verify(got[1].proof, dpop.VerifyOptions{
		Method: http.MethodPost, URL: url, AccessToken: "held-token", MaxAge: time.Minute,
	})
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(proof.Thumbprint, c.Thumbprint()))
}

// An answer slower than the timeout ends the call at the timeout.
func TestDoWithTokenWithTimeoutEndsAtTheTimeout(t *testing.T) {
	srv, _ := resourceStub(t, after(2*time.Second, answerOK))
	c := newTestClient(t, srv.URL)

	began := time.Now()
	_, err := c.DoWithTokenWithTimeout(context.Background(), 100*time.Millisecond, "svc:api", "held-token", http.MethodGet, srv.URL+"/slow", nil, nil)
	took := time.Since(began)

	qt.Check(t, qt.IsTrue(errors.Is(err, context.DeadlineExceeded)), qt.Commentf("%v", err))
	qt.Check(t, qt.IsTrue(took >= 100*time.Millisecond && took < time.Second), qt.Commentf("took %s", took))
}

// The timeout is one for the whole call: a nonce challenge and the request
// repeated after it share it, so two requests that would each fit do not get
// twice the time.
func TestDoWithTokenWithTimeoutCoversTheRepeatedRequest(t *testing.T) {
	challenge := func(w http.ResponseWriter) {
		w.Header().Set(headerDPoPNonce, "resource-nonce")
		w.WriteHeader(http.StatusUnauthorized)
	}
	srv, requests := resourceStub(t, after(300*time.Millisecond, challenge), after(300*time.Millisecond, answerOK))
	c := newTestClient(t, srv.URL)

	_, err := c.DoWithTokenWithTimeout(context.Background(), 450*time.Millisecond, "svc:api", "held-token", http.MethodGet, srv.URL+"/x", nil, nil)
	qt.Check(t, qt.IsTrue(errors.Is(err, context.DeadlineExceeded)), qt.Commentf("%v", err))
	qt.Check(t, qt.HasLen(requests(), 2), qt.Commentf("the challenge was answered before the time ran out"))
}

// Reading the answer is inside the timeout too: a resource that sends its headers
// at once and then stalls ends the call at the timeout, with an error and never
// with the part of the body that came.
func TestDoWithTokenWithTimeoutCoversReadingTheAnswer(t *testing.T) {
	stalled := func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":`))
		w.(http.Flusher).Flush()
		time.Sleep(2 * time.Second)
	}
	srv, _ := resourceStub(t, stalled)
	c := newTestClient(t, srv.URL)

	began := time.Now()
	res, err := c.DoWithTokenWithTimeout(context.Background(), 150*time.Millisecond, "svc:api", "held-token", http.MethodGet, srv.URL+"/x", nil, nil)
	qt.Check(t, qt.IsTrue(errors.Is(err, context.DeadlineExceeded)), qt.Commentf("%v", err))
	qt.Check(t, qt.IsNil(res))
	qt.Check(t, qt.IsTrue(time.Since(began) < time.Second))
}

// A caller that gives up ends the call at once, however long its timeout.
func TestDoWithTokenWithTimeoutEndsWithItsCaller(t *testing.T) {
	srv, _ := resourceStub(t, after(2*time.Second, answerOK))
	c := newTestClient(t, srv.URL)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	began := time.Now()
	_, err := c.DoWithTokenWithTimeout(ctx, time.Minute, "svc:api", "held-token", http.MethodGet, srv.URL+"/slow", nil, nil)
	qt.Check(t, qt.IsTrue(errors.Is(err, context.Canceled)), qt.Commentf("%v", err))
	qt.Check(t, qt.IsTrue(time.Since(began) < time.Second))
}

// A timeout that leaves no time, and a token that is none, are the caller's
// faults: each is refused before anything is sent.
func TestDoWithTokenWithTimeoutRefusesBeforeSending(t *testing.T) {
	srv, requests := resourceStub(t, answerOK)
	c := newTestClient(t, srv.URL)

	for _, timeout := range []time.Duration{0, -time.Second} {
		_, err := c.DoWithTokenWithTimeout(context.Background(), timeout, "svc:api", "held-token", http.MethodGet, srv.URL+"/x", nil, nil)
		qt.Check(t, qt.ErrorMatches(err, `.*a timeout of .*`))
	}
	_, err := c.DoWithTokenWithTimeout(context.Background(), time.Second, "svc:api", " ", http.MethodGet, srv.URL+"/x", nil, nil)
	qt.Check(t, qt.ErrorMatches(err, `.*token is empty.*`))
	qt.Check(t, qt.HasLen(requests(), 0))
}
