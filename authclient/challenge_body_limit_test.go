package authclient

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gmb-lib/go-authbyte/dpop"

	"github.com/go-quicktest/qt"

	"azugo.io/core/validation"
)

// These tests cover the setting that bounds how much of a request body the
// middleware reads before it answers a nonce challenge. They share their server
// and helpers with challenge_body_test.go.

// requireChallengeNotKeptOpen checks that the body was not read before the
// challenge was answered: the first exchange was either cut off or answered with
// a closing 401. Whether the call as a whole then gets through is not asserted,
// since a caller that still reads the 401 may retry and succeed. The handler may
// have run at most once, and never on part of the body.
func requireChallengeNotKeptOpen(t *testing.T, s *bodyServer, sent []byte) {
	t.Helper()

	got := s.exchanges.all()
	qt.Assert(t, qt.Not(qt.HasLen(got, 0)))
	qt.Check(t, qt.IsFalse(challengeKeptOpen(got[0])), qt.Commentf("first exchange: %+v", got[0]))

	qt.Check(t, qt.IsTrue(s.started.Load() <= 1), qt.Commentf("the handler ran %d times", s.started.Load()))

	for _, c := range s.readCalls() {
		qt.Check(t, qt.Equals(c.length, int64(len(sent))))
	}
}

// undeclaredLength hides the length of what it wraps from the HTTP client, which
// then sends the body chunked.
type undeclaredLength struct{ r io.Reader }

func (u undeclaredLength) Read(p []byte) (int, error) { return u.r.Read(p) }

// A body sent without a declared length is read only up to the limit. Past it
// the rest stays on the wire and the server closes the connection after its
// answer, so the connection is not reused, and the handler never runs on a part
// of the body.
func TestAChunkedBodyOverTheDrainLimitIsNotReadToItsEnd(t *testing.T) {
	s := newBodyServer(t, func(c *Configuration) { c.DPoPChallengeDrainLimit = 512 * kib })
	url := s.baseURL + "/api/upload"
	token := s.token(t)

	proof, err := dpop.GenerateProof(s.caller.dpopKey, http.MethodPost, url, token, "")
	qt.Assert(t, qt.IsNil(err))

	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)

	// Whether the connection of the last request was one already used: the
	// connection that carried the first request can only be used again if the
	// server kept it open.
	var reused atomic.Bool

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) }}
	ctx = httptrace.WithClientTrace(ctx, trace)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, undeclaredLength{bytes.NewReader(patternBody(mib))})
	qt.Assert(t, qt.IsNil(err))
	req.Header.Set(headerAuthorization, "DPoP "+token)
	req.Header.Set(headerDPoP, proof)
	req.Header.Set("Content-Type", "application/octet-stream")
	qt.Assert(t, qt.Equals(req.ContentLength, int64(0)))

	client := &http.Client{Transport: tr}

	res, err := client.Do(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()

		qt.Check(t, qt.Equals(res.StatusCode, http.StatusUnauthorized))

		// Another request on the same client: it succeeds on a used connection only
		// if the first one was kept open.
		next, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+"/api/ping", nil)
		qt.Assert(t, qt.IsNil(err))

		got, err := client.Do(next)
		qt.Assert(t, qt.IsNil(err))
		_, _ = io.Copy(io.Discard, got.Body)
		_ = got.Body.Close()

		qt.Check(t, qt.IsFalse(reused.Load()), qt.Commentf("the connection was kept open, so the body was read to its end"))
	}

	qt.Check(t, qt.Equals(s.started.Load(), int32(0)))
	qt.Check(t, qt.HasLen(s.readCalls(), 0))
}

// A body longer than the configured limit is not read before the answer.
func TestABodyOverTheDrainLimitIsNotReadBeforeTheAnswer(t *testing.T) {
	s := newBodyServer(t, func(c *Configuration) { c.DPoPChallengeDrainLimit = 512 * kib })
	body := patternBody(mib)

	_, _ = s.call(t, http.MethodPost, "/api/upload", body)

	requireChallengeNotKeptOpen(t, s, body)
}

// A body within the configured limit is read and the call goes through.
func TestABodyWithinTheDrainLimitIsRead(t *testing.T) {
	s := newBodyServer(t, func(c *Configuration) { c.DPoPChallengeDrainLimit = 512 * kib })
	body := patternBody(300 * kib)

	res, err := s.call(t, http.MethodPost, "/api/upload", body)

	requireBodyReceivedOnce(t, s, res, err, body)
}

// A limit of zero turns the reading off.
func TestNoBodyIsReadBeforeTheAnswerWhenTheDrainLimitIsZero(t *testing.T) {
	s := newBodyServer(t, func(c *Configuration) { c.DPoPChallengeDrainLimit = 0 })
	body := patternBody(mib)

	_, _ = s.call(t, http.MethodPost, "/api/upload", body)

	requireChallengeNotKeptOpen(t, s, body)
}

// With no setting made, the limit is 64 MiB.
func TestTheDrainLimitDefaultsToSixtyFourMebibytes(t *testing.T) {
	cfg := unmarshalBodyTestConfig(t, "http://issuer.invalid")

	qt.Check(t, qt.Equals(cfg.DPoPChallengeDrainLimit, int64(64*mib)))
}

// A negative limit has no meaning and is refused when the configuration is
// validated.
func TestANegativeDrainLimitIsRefused(t *testing.T) {
	cfg := loadBodyTestConfig(t, "http://issuer.invalid")
	cfg.DPoPChallengeDrainLimit = -1

	qt.Check(t, qt.IsNotNil(cfg.Validate(validation.New())))
}

// The key and the environment variable of the setting are bound.
func TestTheDrainLimitIsReadFromItsEnvironmentVariable(t *testing.T) {
	t.Setenv("DPOP_CHALLENGE_DRAIN_LIMIT", "1048576")

	cfg := unmarshalBodyTestConfig(t, "http://issuer.invalid")

	qt.Check(t, qt.Equals(cfg.DPoPChallengeDrainLimit, int64(mib)))
}
