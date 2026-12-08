package authclient

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gmb-lib/go-platform-kit/propagation"
	"github.com/go-quicktest/qt"
)

// caseServer is a token endpoint and one resource handler. It counts the resource
// requests; the token endpoint answers 500 while refuseTokens is set.
type caseServer struct {
	*httptest.Server
	resourceCalls atomic.Int32
	refuseTokens  atomic.Bool
}

func newCaseServer(t *testing.T, resource http.HandlerFunc) *caseServer {
	t.Helper()
	s := &caseServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			if s.refuseTokens.Load() {
				w.WriteHeader(http.StatusInternalServerError)

				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})

			return
		}
		s.resourceCalls.Add(1)
		resource(w, r)
	}))
	t.Cleanup(s.Close)

	return s
}

// servePattern answers n bytes of the pattern, n read from the query.
func servePattern(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	_ = writePattern(w, n)
}

// copySum copies a streamed body through SHA-256 and closes it.
func copySum(t *testing.T, res *StreamResponse) (int64, []byte) {
	t.Helper()
	defer func() { _ = res.Body.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, res.Body)
	qt.Assert(t, qt.IsNil(err))

	return n, h.Sum(nil)
}

// streamShapes calls each of the three streamed shapes.
func streamShapes(t *testing.T, c *Client) map[string]func(ctx context.Context, url string) (*StreamResponse, error) {
	t.Helper()
	person := personToken(t, "org-a", "eID", time.Now().Add(time.Hour))

	return map[string]func(ctx context.Context, url string) (*StreamResponse, error){
		"service": func(ctx context.Context, url string) (*StreamResponse, error) {
			return c.DoServiceStream(ctx, "svc:document", "documents:read", http.MethodGet, url, nil, nil)
		},
		"tenant": func(ctx context.Context, url string) (*StreamResponse, error) {
			return c.DoServiceForTenantStream(ctx, "svc:document", "documents:read", "org-a", http.MethodGet, url, nil, nil)
		},
		"onBehalf": func(ctx context.Context, url string) (*StreamResponse, error) {
			return c.DoServiceOnBehalfStream(ctx, "svc:document", "documents:read", "internal-123", person, http.MethodGet, url, nil, nil)
		},
	}
}

// LC03: the streamed call caps nothing: bodies around the buffered limit arrive whole.
func TestAStreamedCallCapsNothingAroundTheBufferedLimit(t *testing.T) {
	s := newCaseServer(t, servePattern)
	c := newTestClient(t, s.URL)

	for _, size := range []int64{BufferedBodyLimit - 1, BufferedBodyLimit, BufferedBodyLimit + 1} {
		res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet,
			s.URL+"/f?n="+strconv.FormatInt(size, 10), nil, nil)
		qt.Assert(t, qt.IsNil(err))
		n, sum := copySum(t, res)
		qt.Check(t, qt.Equals(n, size))
		qt.Check(t, qt.DeepEquals(sum, patternSum(t, size)))
	}
}

// LC04: the largest file a store keeps arrives whole through each of the three shapes.
func TestEachStreamedShapeCarriesTheLargestStoredFile(t *testing.T) {
	s := newCaseServer(t, servePattern)
	c := newTestClient(t, s.URL)

	for name, call := range streamShapes(t, c) {
		for _, size := range []int64{26214399, 26214400} {
			res, err := call(withDeadline(t), s.URL+"/f?n="+strconv.FormatInt(size, 10))
			qt.Assert(t, qt.IsNil(err), qt.Commentf("%s %d", name, size))
			n, sum := copySum(t, res)
			qt.Check(t, qt.Equals(n, size), qt.Commentf("%s", name))
			qt.Check(t, qt.DeepEquals(sum, patternSum(t, size)), qt.Commentf("%s", name))
		}
	}
}

// LC05: a refusal of any kind is an answer, not an error.
func TestAStreamedCallReturnsEveryRefusalAsAnAnswer(t *testing.T) {
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		code, _ := strconv.Atoi(r.URL.Query().Get("code"))
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"status":` + strconv.Itoa(code) + `}`))
	})
	c := newTestClient(t, s.URL)

	for _, code := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusInternalServerError} {
		res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet,
			s.URL+"/f?code="+strconv.Itoa(code), nil, nil)
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(res.StatusCode, code))
		body, err := ReadAtMost(res, 1024)
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(string(body), `{"status":`+strconv.Itoa(code)+`}`))
	}
}

// LC06: ReadAtMost around its own limit, and on an empty body; the error carries
// no body bytes; the body is closed either way.
func TestReadAtMostAroundItsLimit(t *testing.T) {
	const max = 100
	for _, tc := range []struct {
		size     int
		tooLarge bool
	}{{0, false}, {max - 1, false}, {max, false}, {max + 1, true}} {
		body := &closeRecorder{Reader: strings.NewReader(strings.Repeat("x", tc.size))}
		got, err := ReadAtMost(&StreamResponse{Body: body, method: http.MethodGet, url: "http://store/f"}, max)
		qt.Check(t, qt.IsTrue(body.closed), qt.Commentf("size %d", tc.size))
		if tc.tooLarge {
			var tooLarge *ResponseTooLargeError
			qt.Check(t, qt.ErrorAs(err, &tooLarge))
			qt.Check(t, qt.IsNil(got))
			qt.Check(t, qt.IsFalse(strings.Contains(err.Error(), "xxxx")))

			continue
		}
		qt.Check(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(len(got), tc.size))
		qt.Check(t, qt.IsNotNil(got))
	}
}

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true

	return nil
}

// LC07: a streamed body that ends early, by its declared length or mid-chunk, is a
// read error, never a clean end.
func TestAStreamedBodyThatEndsEarlyIsAnError(t *testing.T) {
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		if r.URL.Path == "/length" {
			_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n" + strings.Repeat("a", 400))
		} else {
			_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789")
		}
		_ = buf.Flush()
		_ = conn.Close()
	})
	c := newTestClient(t, s.URL)

	for _, path := range []string{"/length", "/chunked"} {
		res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, s.URL+path, nil, nil)
		qt.Assert(t, qt.IsNil(err))
		_, err = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		qt.Check(t, qt.IsNotNil(err), qt.Commentf("%s", path))
	}
}

// LC08, LC09: one retry on a nonce challenge, whatever the challenge's body; a
// second challenge is handed to the caller.
func TestAStreamedCallRetriesOnceAndHandsOverASecondChallenge(t *testing.T) {
	var always atomic.Bool
	var calls atomic.Int32
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 || always.Load() {
			w.Header().Set(headerDPoPNonce, "nonce-"+strconv.Itoa(int(calls.Load())))
			w.WriteHeader(http.StatusUnauthorized)
			_ = writePattern(w, 2<<20)

			return
		}
		servePattern(w, r)
	})
	c := newTestClient(t, s.URL)

	res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, s.URL+"/f?n=100", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusOK))
	n, _ := copySum(t, res)
	qt.Check(t, qt.Equals(n, int64(100)))
	qt.Check(t, qt.Equals(s.resourceCalls.Load(), int32(2)))

	always.Store(true)
	before := s.resourceCalls.Load()
	res, err = c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, s.URL+"/f?n=100", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusUnauthorized))
	_ = res.Body.Close()
	qt.Check(t, qt.Equals(s.resourceCalls.Load()-before, int32(2)))
}

// LC10: a caller that closes the body unread, many times, leaves nothing behind.
func TestClosingStreamedBodiesUnreadLeavesNothingBehind(t *testing.T) {
	s := newCaseServer(t, servePattern)
	c := newTestClient(t, s.URL)
	url := s.URL + "/f?n=" + strconv.Itoa(256<<10)

	warm, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, url, nil, nil)
	qt.Assert(t, qt.IsNil(err))
	_ = warm.Body.Close()
	settle()
	before := runtime.NumGoroutine()

	for range 50 {
		res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, url, nil, nil)
		qt.Assert(t, qt.IsNil(err))
		_ = res.Body.Close()
	}

	res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, url, nil, nil)
	qt.Assert(t, qt.IsNil(err))
	n, _ := copySum(t, res)
	qt.Check(t, qt.Equals(n, int64(256<<10)))

	after := before + 1000
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if after = runtime.NumGoroutine(); after <= before+4 {
			break
		}
	}
	qt.Check(t, qt.IsTrue(after <= before+4), qt.Commentf("goroutines before %d, after %d", before, after))
}

func settle() {
	for range 3 {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
	}
}

// LC11: closing a body half way ends the sender's connection promptly.
func TestClosingAStreamedBodyHalfWayEndsTheConnection(t *testing.T) {
	writeFailed := make(chan time.Time, 1)
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		const size = 26214400
		w.Header().Set("Content-Length", strconv.Itoa(size))
		for sent := 0; sent < size; sent += len(patternChunk) {
			if _, err := w.Write(patternChunk); err != nil {
				writeFailed <- time.Now()

				return
			}
			w.(http.Flusher).Flush()
		}
	})
	c := newTestClient(t, s.URL)

	res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, s.URL+"/f", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	_, err = io.CopyN(io.Discard, res.Body, 12<<20)
	qt.Assert(t, qt.IsNil(err))
	closedAt := time.Now()
	_ = res.Body.Close()

	select {
	case at := <-writeFailed:
		qt.Check(t, qt.IsTrue(at.Sub(closedAt) < time.Second), qt.Commentf("the sender noticed after %s", at.Sub(closedAt)))
	case <-time.After(3 * time.Second):
		t.Fatal("the sender was still writing 3 s after the body was closed")
	}
}

// LC12: the context's deadline ends a stalled body read after about its length.
func TestAStreamedCallsDeadlineEndsAStalledBody(t *testing.T) {
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4096")
		_, _ = w.Write(make([]byte, 1024))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	c := newTestClient(t, s.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	res, err := c.DoServiceStream(ctx, "svc:document", "documents:read", http.MethodGet, s.URL+"/f", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	_, err = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	took := time.Since(start)

	qt.Check(t, qt.ErrorIs(err, context.DeadlineExceeded))
	qt.Check(t, qt.IsTrue(took >= 250*time.Millisecond && took < 2*time.Second), qt.Commentf("took %s", took))
}

// LC13: no client-level timeout cuts a streamed body; the buffered call on the
// same answer is cut by it, which shows the timeout is real.
func TestNoClientTimeoutCutsAStreamedBody(t *testing.T) {
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2048")
		_, _ = w.Write(make([]byte, 1024))
		w.(http.Flusher).Flush()
		time.Sleep(600 * time.Millisecond)
		_, _ = w.Write(make([]byte, 1024))
	})
	c := newTestClient(t, s.URL)
	c.httpc.Timeout = 200 * time.Millisecond

	res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, s.URL+"/f", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	n, _ := copySum(t, res)
	qt.Check(t, qt.Equals(n, int64(2048)))

	_, err = c.DoService(context.Background(), "svc:document", "documents:read", http.MethodGet, s.URL+"/f", nil, nil)
	qt.Check(t, qt.IsNotNil(err))
}

// LC14: a refused token ends the call before the resource is asked.
func TestARefusedTokenEndsAStreamedCallBeforeTheResource(t *testing.T) {
	s := newCaseServer(t, servePattern)
	s.refuseTokens.Store(true)
	c := newTestClient(t, s.URL)

	for name, call := range streamShapes(t, c) {
		res, err := call(withDeadline(t), s.URL+"/f?n=10")
		qt.Check(t, qt.IsNotNil(err), qt.Commentf("%s", name))
		qt.Check(t, qt.IsNil(res), qt.Commentf("%s", name))
	}
	qt.Check(t, qt.Equals(s.resourceCalls.Load(), int32(0)))
}

// LC15, LC16: every buffered call holds an answer at the limit and refuses one past it.
func TestEveryBufferedCallHoldsTheLimitAndRefusesPastIt(t *testing.T) {
	s := newCaseServer(t, servePattern)
	c := newTestClient(t, s.URL)
	person := personToken(t, "org-a", "eID", time.Now().Add(time.Hour))
	ctx := context.Background()

	calls := map[string]func(url string) (*BackgroundResponse, error){
		"service": func(url string) (*BackgroundResponse, error) {
			return c.DoService(ctx, "svc:document", "documents:read", http.MethodGet, url, nil, nil)
		},
		"tenant": func(url string) (*BackgroundResponse, error) {
			return c.DoServiceForTenant(ctx, "svc:document", "documents:read", "org-a", http.MethodGet, url, nil, nil)
		},
		"onBehalf": func(url string) (*BackgroundResponse, error) {
			return c.DoServiceOnBehalf(ctx, "svc:document", "documents:read", "internal-123", person, http.MethodGet, url, nil, nil)
		},
		"serviceTimeout": func(url string) (*BackgroundResponse, error) {
			return c.DoServiceWithTimeout(ctx, 30*time.Second, "svc:document", "documents:read", http.MethodGet, url, nil, nil)
		},
		"onBehalfTimeout": func(url string) (*BackgroundResponse, error) {
			return c.DoServiceOnBehalfWithTimeout(ctx, 30*time.Second, "svc:document", "documents:read", "internal-123", person, http.MethodGet, url, nil, nil)
		},
		"withToken": func(url string) (*BackgroundResponse, error) {
			return c.DoWithToken(ctx, "svc:document", "tok", http.MethodGet, url, nil, nil)
		},
	}

	for name, call := range calls {
		for _, size := range []int64{BufferedBodyLimit - 1, BufferedBodyLimit} {
			res, err := call(s.URL + "/f?n=" + strconv.FormatInt(size, 10))
			qt.Assert(t, qt.IsNil(err), qt.Commentf("%s %d", name, size))
			qt.Check(t, qt.Equals(int64(len(res.Body)), size), qt.Commentf("%s", name))
		}
		res, err := call(s.URL + "/f?n=" + strconv.FormatInt(BufferedBodyLimit+1, 10))
		qt.Check(t, qt.IsNil(res), qt.Commentf("%s", name))
		var tooLarge *ResponseTooLargeError
		qt.Check(t, qt.ErrorAs(err, &tooLarge), qt.Commentf("%s", name))
	}
}

// LC18 (as built): a challenge's body is never returned, so it is thrown away
// after at most 1 MiB whatever its length, and the call is repeated.
func TestABufferedCallRetriesAChallengeWhateverItsBody(t *testing.T) {
	var calls atomic.Int32
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set(headerDPoPNonce, "nonce-1")
			w.Header().Set("Content-Length", strconv.FormatInt(BufferedBodyLimit+1, 10))
			w.WriteHeader(http.StatusUnauthorized)
			_ = writePattern(w, BufferedBodyLimit+1)

			return
		}
		servePattern(w, r)
	})
	c := newTestClient(t, s.URL)

	res, err := c.DoService(context.Background(), "svc:document", "documents:read", http.MethodGet, s.URL+"/f?n=64", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusOK))
	qt.Check(t, qt.Equals(len(res.Body), 64))
	qt.Check(t, qt.Equals(calls.Load(), int32(2)))
}

// LC19: a small answer and a small refusal on the buffered path are as before.
func TestTheBufferedPathKeepsSmallAnswersAndRefusals(t *testing.T) {
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"code":"err:x:y"}`))

			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"v":"` + strings.Repeat("a", 2048) + `"}`))
	})
	c := newTestClient(t, s.URL)

	res, err := c.DoService(context.Background(), "svc:x", "x:read", http.MethodGet, s.URL+"/ok", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusOK))
	qt.Check(t, qt.Equals(len(res.Body), 2048+8))

	res, err = c.DoService(context.Background(), "svc:x", "x:read", http.MethodGet, s.URL+"/fail", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusInternalServerError))
	qt.Check(t, qt.Equals(string(res.Body), `{"code":"err:x:y"}`))
}

// ReadAtMost with the largest limit reads the whole body; a negative limit is an error.
func TestReadAtMostAtTheEdgesOfItsLimit(t *testing.T) {
	body := &closeRecorder{Reader: strings.NewReader("0123456789")}
	got, err := ReadAtMost(&StreamResponse{Body: body}, math.MaxInt64)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(got), "0123456789"))
	qt.Check(t, qt.IsTrue(body.closed))

	body = &closeRecorder{Reader: strings.NewReader("0123456789")}
	got, err = ReadAtMost(&StreamResponse{Body: body}, -1)
	qt.Check(t, qt.ErrorMatches(err, `.*a read limit of -1 bytes`))
	var tooLarge *ResponseTooLargeError
	qt.Check(t, qt.IsFalse(errors.As(err, &tooLarge)))
	qt.Check(t, qt.IsNil(got))
	qt.Check(t, qt.IsTrue(body.closed))
}

// No call follows a redirect: the 3xx is the answer, and its target is never asked.
func TestNoCallFollowsARedirect(t *testing.T) {
	var targetAsked atomic.Bool
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			targetAsked.Store(true)
			servePattern(w, r)

			return
		}
		http.Redirect(w, r, "/target?n=10", http.StatusFound)
	})
	c := newTestClient(t, s.URL)

	res, err := c.DoService(context.Background(), "svc:document", "documents:read", http.MethodGet, s.URL+"/moved", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusFound))

	sres, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, s.URL+"/moved", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(sres.StatusCode, http.StatusFound))
	_ = sres.Body.Close()

	qt.Check(t, qt.IsFalse(targetAsked.Load()))
}

// BodyWithCancel closes the body and cancels the context together, once the
// writer that holds it closes it.
func TestBodyWithCancelCancelsWhenTheBodyIsClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	body := &closeRecorder{Reader: strings.NewReader("x")}
	rc := (&StreamResponse{Body: body}).BodyWithCancel(cancel)

	qt.Check(t, qt.IsNil(ctx.Err()))
	qt.Check(t, qt.IsNil(rc.Close()))
	qt.Check(t, qt.IsTrue(body.closed))
	qt.Check(t, qt.ErrorIs(ctx.Err(), context.Canceled))
}

// closeCounting counts the resource answers' bodies a transport hands out and the
// ones closed, and how many were closed when each resource request was sent; the
// token endpoint's are not counted.
type closeCounting struct {
	base           http.RoundTripper
	opened, closed atomic.Int32
	mu             sync.Mutex
	closedAtSend   []int32
}

func (c *closeCounting) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/token") {
		return c.base.RoundTrip(r)
	}
	c.mu.Lock()
	c.closedAtSend = append(c.closedAtSend, c.closed.Load())
	c.mu.Unlock()
	res, err := c.base.RoundTrip(r)
	if err != nil {
		return res, err
	}
	c.opened.Add(1)
	res.Body = &countedBody{ReadCloser: res.Body, closed: &c.closed}

	return res, nil
}

type countedBody struct {
	io.ReadCloser
	closed *atomic.Int32
	once   sync.Once
}

func (b *countedBody) Close() error {
	b.once.Do(func() { b.closed.Add(1) })

	return b.ReadCloser.Close()
}

// A challenge's body is closed before the call is repeated, on both paths.
func TestAChallengesBodyIsClosedBeforeTheRetry(t *testing.T) {
	var calls atomic.Int32
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1)%2 == 1 {
			w.Header().Set(headerDPoPNonce, "nonce-"+strconv.Itoa(int(calls.Load())))
			w.WriteHeader(http.StatusUnauthorized)
			_ = writePattern(w, 2<<20)

			return
		}
		servePattern(w, r)
	})
	c := newTestClient(t, s.URL)
	buffered := &closeCounting{base: c.httpc.Transport}
	c.httpc.Transport = buffered
	streamed := &closeCounting{base: c.httpcNoTimeout.Transport}
	c.httpcNoTimeout.Transport = streamed

	res, err := c.DoService(context.Background(), "svc:document", "documents:read", http.MethodGet, s.URL+"/f?n=10", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(len(res.Body), 10))
	qt.Check(t, qt.Equals(buffered.opened.Load(), int32(2)))
	qt.Check(t, qt.Equals(buffered.closed.Load(), int32(2)))
	qt.Check(t, qt.DeepEquals(buffered.closedAtSend, []int32{0, 1}))

	sres, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, s.URL+"/f?n=10", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(streamed.opened.Load(), int32(2)))
	qt.Check(t, qt.Equals(streamed.closed.Load(), int32(1)))
	_ = sres.Body.Close()
	qt.Check(t, qt.Equals(streamed.closed.Load(), int32(2)))
	qt.Check(t, qt.DeepEquals(streamed.closedAtSend, []int32{0, 1}))
}

// LC02: two streamed calls send two different proofs, the bearer and the
// correlation id of the context.
func TestAStreamedCallSendsAFreshProofTheBearerAndTheCorrelationID(t *testing.T) {
	var mu sync.Mutex
	var proofs, auths, cids []string
	s := newCaseServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		proofs = append(proofs, r.Header.Get(headerDPoP))
		auths = append(auths, r.Header.Get(headerAuthorization))
		cids = append(cids, r.Header.Get(propagation.HeaderCorrelationID))
		mu.Unlock()
		servePattern(w, r)
	})
	c := newTestClient(t, s.URL)
	ctx := propagation.WithCorrelationID(withDeadline(t), "corr-1")

	for range 2 {
		res, err := c.DoServiceStream(ctx, "svc:document", "documents:read", http.MethodGet, s.URL+"/f?n=10", nil, nil)
		qt.Assert(t, qt.IsNil(err))
		_ = res.Body.Close()
	}

	mu.Lock()
	defer mu.Unlock()
	qt.Assert(t, qt.HasLen(proofs, 2))
	qt.Check(t, qt.Not(qt.Equals(proofs[0], proofs[1])))
	qt.Check(t, qt.Not(qt.Equals(proofs[0], "")))
	qt.Check(t, qt.DeepEquals(auths, []string{"DPoP tok", "DPoP tok"}))
	qt.Check(t, qt.DeepEquals(cids, []string{"corr-1", "corr-1"}))
}
