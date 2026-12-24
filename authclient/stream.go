package authclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gmb-lib/go-authbyte/internal/outbound"
)

// StreamResponse is an answer whose body has not been read: the streamed
// counterpart of BackgroundResponse, for file bytes a caller copies onward rather
// than holds. The caller owns Body and must Close it.
//
// An answer of any status is a StreamResponse, a refusal included: the library
// reads none of the body, so the caller decides how much of a refusal it reads
// (ReadAtMost) and how a file's bytes are copied.
type StreamResponse struct {
	StatusCode int
	Header     http.Header
	Body       io.ReadCloser

	method string
	url    string
}

// DoServiceStream is DoService with the answer's body handed to the caller
// unread, for file bytes of any length. The token, the DPoP proof, the
// correlation id and the one retry on a resource DPoP-Nonce challenge are
// DoService's.
//
// The call runs with no client-level timeout, which would cut a long body short:
// ctx's deadline is its only limit, so ctx must have one, or the call is refused
// with ErrNoDeadline before anything is sent. Cancelling ctx ends the body read
// with an error, so ctx and Body must both live until the copy ends: a writer
// that reads the body after the handler has returned (fasthttp's SetBodyStream)
// is handed both, and the context is cancelled when the body is closed.
func (c *Client) DoServiceStream(ctx context.Context, audience, scope, method, fullURL string, reqHeader http.Header, body []byte) (*StreamResponse, error) {
	method = strings.ToUpper(method)
	if err := requireDeadline(ctx, method, fullURL); err != nil {
		return nil, err
	}

	token, err := c.AcquireServiceToken(ctx, audience, scope)
	if err != nil {
		return nil, err
	}

	return c.doStream(ctx, audience, token, method, fullURL, reqHeader, body)
}

// DoServiceForTenantStream is DoServiceForTenant with the answer's body handed to
// the caller unread; see DoServiceStream.
func (c *Client) DoServiceForTenantStream(ctx context.Context, audience, scope, tenant, method, fullURL string, reqHeader http.Header, body []byte) (*StreamResponse, error) {
	method = strings.ToUpper(method)
	if err := requireDeadline(ctx, method, fullURL); err != nil {
		return nil, err
	}

	token, err := c.AcquireServiceTokenForTenant(ctx, audience, scope, tenant)
	if err != nil {
		return nil, err
	}

	return c.doStream(ctx, audience, token, method, fullURL, reqHeader, body)
}

// DoServiceOnBehalfStream is DoServiceOnBehalf with the answer's body handed to
// the caller unread; see DoServiceStream.
func (c *Client) DoServiceOnBehalfStream(ctx context.Context, audience, scope, subjectSub, subjectToken, method, fullURL string, reqHeader http.Header, body []byte) (*StreamResponse, error) {
	method = strings.ToUpper(method)
	if err := requireDeadline(ctx, method, fullURL); err != nil {
		return nil, err
	}

	token, err := c.AcquireDelegatedToken(ctx, audience, scope, subjectSub, subjectToken)
	if err != nil {
		return nil, err
	}

	return c.doStream(ctx, audience, token, method, fullURL, reqHeader, body)
}

// BodyWithCancel answers Body as a ReadCloser whose Close also calls cancel: for
// handing the body to a writer that reads it after the handler has returned
// (fasthttp's SetBodyStream, which closes it at the end), so the call's context
// lives exactly as long as the copy. The caller then neither defers cancel nor
// closes Body itself. A nil cancel only closes the body.
func (r *StreamResponse) BodyWithCancel(cancel context.CancelFunc) io.ReadCloser {
	if cancel == nil {
		cancel = func() {}
	}

	return &cancelOnClose{ReadCloser: r.Body, cancel: cancel}
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	defer b.cancel()

	return b.ReadCloser.Close()
}

// ReadAtMost reads r's body to its end when it holds at most max bytes, and
// closes it. A longer body is *ResponseTooLargeError and a read that fails is an
// error wrapping the cause; neither answers the bytes read so far. It is meant
// for a refusal's small JSON, never for file bytes.
func ReadAtMost(r *StreamResponse, max int64) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()

	return readCapped(r.Body, max, r.method, r.url)
}

// doStream sends the call on the timeout-free client and hands the answer back
// with its body unread.
func (c *Client) doStream(ctx context.Context, nonceKey, token, method, fullURL string, reqHeader http.Header, body []byte) (*StreamResponse, error) {
	// The body is the caller's to read, possibly after its handler returned, so the
	// context is stopped when the body is closed and not before.
	ctx, stop := outbound.Context(ctx)

	resp, err := c.send(ctx, c.httpcNoTimeout, nonceKey, token, method, fullURL, reqHeader, body)
	if err != nil {
		stop()

		return nil, err
	}

	return &StreamResponse{
		StatusCode: resp.StatusCode,
		Header:     resp.Header,
		Body:       &cancelOnClose{ReadCloser: resp.Body, cancel: stop},
		method:     method,
		url:        fullURL,
	}, nil
}

// ErrNoDeadline is the refusal of a streamed call whose context has no deadline,
// found with errors.Is.
var ErrNoDeadline = errors.New("a streamed call needs a context with a deadline")

// requireDeadline refuses a streamed call whose context has no deadline: the
// timeout-free client is never used without one.
func requireDeadline(ctx context.Context, method, fullURL string) error {
	if _, ok := ctx.Deadline(); !ok {
		return fmt.Errorf("auth-client: %s %s: %w", method, fullURL, ErrNoDeadline)
	}

	return nil
}
