package authclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

// patternChunk is a whole number of the pattern's 251-byte periods, so a body
// written chunk by chunk is the same byte sequence however it is cut.
var patternChunk = func() []byte {
	b := make([]byte, 251*256)
	for i := range b {
		b[i] = byte(i % 251)
	}

	return b
}()

// writePattern writes the first n bytes of the pattern to w.
func writePattern(w io.Writer, n int64) error {
	for n > 0 {
		k := min(n, int64(len(patternChunk)))
		if _, err := w.Write(patternChunk[:k]); err != nil {
			return err
		}
		n -= k
	}

	return nil
}

// patternSum is the SHA-256 of the first n bytes of the pattern.
func patternSum(t *testing.T, n int64) []byte {
	t.Helper()
	h := sha256.New()
	qt.Assert(t, qt.IsNil(writePattern(h, n)))

	return h.Sum(nil)
}

// fileStub is a token endpoint and a resource service in one. Every token
// request's form is recorded; every resource request is counted with the nonce
// its proof carried.
//
//	/file?n=N     answers N bytes of the pattern, with its length
//	/short        promises 1000 bytes, sends 10 and closes the connection
//	/refuse       answers 403 with a small JSON body
//	/challenge?n=N answers the first request 401 with a DPoP-Nonce, then as /file
//	/stall        sends 10 bytes of a promised 1000 and waits for the caller to go
type fileStub struct {
	mu         sync.Mutex
	tokenForms []map[string]string
	nonces     []string
	challenged bool
	server     *httptest.Server
}

func newFileStub(t *testing.T) *fileStub {
	t.Helper()
	s := &fileStub{}
	s.server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.server.Close)

	return s
}

func (s *fileStub) serve(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/token") {
		_ = r.ParseForm()
		s.mu.Lock()
		got := map[string]string{}
		for k := range r.PostForm {
			got[k] = r.PostForm.Get(k)
		}
		s.tokenForms = append(s.tokenForms, got)
		n := len(s.tokenForms)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-" + strconv.Itoa(n), "expires_in": 300})

		return
	}

	s.mu.Lock()
	s.nonces = append(s.nonces, proofNonce(r.Header.Get(headerDPoP)))
	first := !s.challenged
	s.mu.Unlock()

	size, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)

	switch r.URL.Path {
	case "/challenge":
		if first {
			s.mu.Lock()
			s.challenged = true
			s.mu.Unlock()
			w.Header().Set(headerDPoPNonce, "nonce-1")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))

			return
		}

		fallthrough
	case "/file":
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		_ = writePattern(w, size)
	case "/refuse":
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"err:documents:forbidden"}`))
	case "/short":
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n0123456789")
		_ = buf.Flush()
		_ = conn.Close()
	case "/stall":
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("0123456789"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *fileStub) resourceNonces() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]string(nil), s.nonces...)
}

func (s *fileStub) tokenCalls() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]map[string]string(nil), s.tokenForms...)
}

// proofNonce reads the nonce claim out of a DPoP proof, empty when it has none.
func proofNonce(proof string) string {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var cl struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(raw, &cl)

	return cl.Nonce
}

func withDeadline(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	return ctx
}

// An answer exactly as long as the buffered limit is held whole.
func TestTheBufferedCallHoldsAnAnswerAtItsLimit(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)

	res, err := c.DoService(context.Background(), "svc:document", "documents:read", http.MethodGet,
		stub.server.URL+"/file?n="+strconv.FormatInt(BufferedBodyLimit, 10), nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusOK))
	qt.Check(t, qt.Equals(int64(len(res.Body)), BufferedBodyLimit))
	sum := sha256.Sum256(res.Body)
	qt.Check(t, qt.DeepEquals(sum[:], patternSum(t, BufferedBodyLimit)))
}

// One byte past the limit is refused with the typed error, never handed over cut
// to the limit with a 200.
func TestTheBufferedCallRefusesAnAnswerOverItsLimit(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)
	url := stub.server.URL + "/file?n=" + strconv.FormatInt(BufferedBodyLimit+1, 10)

	res, err := c.DoService(context.Background(), "svc:document", "documents:read", "get", url, nil, nil)
	qt.Check(t, qt.IsNil(res))

	var tooLarge *ResponseTooLargeError
	qt.Assert(t, qt.ErrorAs(err, &tooLarge))
	qt.Check(t, qt.Equals(tooLarge.Limit, BufferedBodyLimit))
	qt.Check(t, qt.Equals(tooLarge.Method, http.MethodGet))
	qt.Check(t, qt.Equals(tooLarge.URL, url))
}

// The other buffered forms take the same read: one of them over the limit too.
func TestTheBufferedTimeoutFormRefusesAnAnswerOverItsLimit(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)

	_, err := c.DoServiceWithTimeout(context.Background(), 30*time.Second, "svc:document", "documents:read",
		http.MethodGet, stub.server.URL+"/file?n="+strconv.FormatInt(BufferedBodyLimit+1, 10), nil, nil)

	var tooLarge *ResponseTooLargeError
	qt.Check(t, qt.ErrorAs(err, &tooLarge))
}

// A connection lost in the middle of the body is an error: before, the bytes that
// had arrived came back as a whole answer with its 200.
func TestTheBufferedCallRefusesABodyCutShort(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)

	res, err := c.DoService(context.Background(), "svc:document", "documents:read", http.MethodGet,
		stub.server.URL+"/short", nil, nil)
	qt.Check(t, qt.IsNil(res))
	qt.Assert(t, qt.IsNotNil(err))
	qt.Check(t, qt.ErrorIs(err, io.ErrUnexpectedEOF))

	var tooLarge *ResponseTooLargeError
	qt.Check(t, qt.IsFalse(errors.As(err, &tooLarge)))
}

// A file longer than the buffered limit arrives whole through the streamed call.
func TestAStreamedCallCopiesAFileLongerThanTheBufferedLimit(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)
	size := BufferedBodyLimit + 4<<20

	res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet,
		stub.server.URL+"/file?n="+strconv.FormatInt(size, 10), nil, nil)
	qt.Assert(t, qt.IsNil(err))
	defer func() { _ = res.Body.Close() }()
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusOK))
	qt.Check(t, qt.Equals(res.Header.Get("Content-Length"), strconv.FormatInt(size, 10)))

	h := sha256.New()
	n, err := io.Copy(h, res.Body)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(n, size))
	qt.Check(t, qt.DeepEquals(h.Sum(nil), patternSum(t, size)))
}

// A streamed call runs with no client-level timeout, so a context without a
// deadline is refused before a token is asked for or anything is sent.
func TestAStreamedCallNeedsADeadline(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)
	url := stub.server.URL + "/file?n=10"
	ctx := context.Background()

	_, err := c.DoServiceStream(ctx, "svc:document", "documents:read", http.MethodGet, url, nil, nil)
	qt.Check(t, qt.ErrorIs(err, ErrNoDeadline))
	_, err = c.DoServiceForTenantStream(ctx, "svc:document", "documents:read", "org-a", http.MethodGet, url, nil, nil)
	qt.Check(t, qt.ErrorIs(err, ErrNoDeadline))
	_, err = c.DoServiceOnBehalfStream(ctx, "svc:document", "documents:read", "internal-123",
		personToken(t, "org-a", "eID", time.Now().Add(time.Hour)), http.MethodGet, url, nil, nil)
	qt.Check(t, qt.ErrorIs(err, ErrNoDeadline))

	qt.Check(t, qt.HasLen(stub.tokenCalls(), 0))
	qt.Check(t, qt.HasLen(stub.resourceNonces(), 0))
}

// A refusal comes back as an answer, its body unread; the caller reads it with
// its own cap, and a body over that cap is the typed error.
func TestAStreamedCallHandsARefusalToTheCaller(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)
	url := stub.server.URL + "/refuse"

	res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, url, nil, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusForbidden))
	body, err := ReadAtMost(res, 1024)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(body), `{"code":"err:documents:forbidden"}`))

	res, err = c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet, url, nil, nil)
	qt.Assert(t, qt.IsNil(err))
	body, err = ReadAtMost(res, 4)
	qt.Check(t, qt.IsNil(body))
	var tooLarge *ResponseTooLargeError
	qt.Assert(t, qt.ErrorAs(err, &tooLarge))
	qt.Check(t, qt.Equals(tooLarge.Limit, int64(4)))
	qt.Check(t, qt.Equals(tooLarge.URL, url))
	qt.Check(t, qt.Equals(tooLarge.Method, http.MethodGet))
}

// A nonce challenge is answered once, with the nonce in the second proof.
func TestAStreamedCallRetriesOnceOnANonceChallenge(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)

	res, err := c.DoServiceStream(withDeadline(t), "svc:document", "documents:read", http.MethodGet,
		stub.server.URL+"/challenge?n=100", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	body, err := ReadAtMost(res, 1024)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(res.StatusCode, http.StatusOK))
	qt.Check(t, qt.Equals(len(body), 100))
	qt.Check(t, qt.DeepEquals(stub.resourceNonces(), []string{"", "nonce-1"}))
}

// Cancelling the context ends a body read that is under way, with an error.
func TestCancellingAStreamedCallEndsItsBodyRead(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := c.DoServiceStream(ctx, "svc:document", "documents:read", http.MethodGet, stub.server.URL+"/stall", nil, nil)
	qt.Assert(t, qt.IsNil(err))
	defer func() { _ = res.Body.Close() }()

	first := make([]byte, 10)
	_, err = io.ReadFull(res.Body, first)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(first), "0123456789"))

	cancel()
	_, err = io.Copy(io.Discard, res.Body)
	qt.Check(t, qt.IsNotNil(err))
}

// The tenant form asks a token for the organisation, the on-behalf form exchanges
// the person's token: each streamed shape takes its buffered twin's token.
func TestEachStreamedShapeAsksItsOwnToken(t *testing.T) {
	stub := newFileStub(t)
	c := newTestClient(t, stub.server.URL)
	url := stub.server.URL + "/file?n=10"
	person := personToken(t, "org-a", "eID", time.Now().Add(time.Hour))

	res, err := c.DoServiceForTenantStream(withDeadline(t), "svc:document", "documents:read", "org-a", http.MethodGet, url, nil, nil)
	qt.Assert(t, qt.IsNil(err))
	_ = res.Body.Close()

	res, err = c.DoServiceOnBehalfStream(withDeadline(t), "svc:document", "documents:read", "internal-123", person, http.MethodGet, url, nil, nil)
	qt.Assert(t, qt.IsNil(err))
	body, err := ReadAtMost(res, 1024)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(bytes.Equal(body, patternChunk[:10])))

	calls := stub.tokenCalls()
	qt.Assert(t, qt.HasLen(calls, 2))
	qt.Check(t, qt.Equals(calls[0]["tenant"], "org-a"))
	qt.Check(t, qt.Equals(calls[0]["subject_token"], ""))
	qt.Check(t, qt.Equals(calls[1]["subject_token"], person))
}
