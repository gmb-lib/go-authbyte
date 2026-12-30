package authclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/go-quicktest/qt"
)

// challengingTokens answers the token endpoint's first challenges requests with
// status, nonce and body, then issues a token. It records each proof's nonce.
func challengingTokens(t *testing.T, challenges, status int, nonce, body string) (*Client, func() []string) {
	t.Helper()

	var (
		mu     sync.Mutex
		nonces []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		nonces = append(nonces, proofNonce(r.Header.Get(headerDPoP)))
		n := len(nonces)
		mu.Unlock()

		if n <= challenges {
			if nonce != "" {
				w.Header().Set(headerDPoPNonce, nonce)
			}

			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 300})
	}))
	t.Cleanup(srv.Close)

	return newTestClient(t, srv.URL), func() []string {
		mu.Lock()
		defer mu.Unlock()

		return append([]string(nil), nonces...)
	}
}

// tokenAsks are every way this client asks the token endpoint for a token.
func tokenAsks(t *testing.T) map[string]func(c *Client) (string, error) {
	t.Helper()

	ctx := context.Background()
	key := presentedKey(t)

	return map[string]func(c *Client) (string, error){
		"service": func(c *Client) (string, error) { return c.AcquireServiceToken(ctx, "svc:t", "read") },
		"tenant": func(c *Client) (string, error) {
			return c.AcquireServiceTokenForTenant(ctx, "svc:t", "read", "org-1")
		},
		"delegated": func(c *Client) (string, error) {
			return c.AcquireDelegatedToken(ctx, "svc:t", "read", "a-person", "a-token")
		},
		"exchange": func(c *Client) (string, error) {
			return c.ExchangeDelegatedToken(ctx, "svc:t", "read", "a-token")
		},
		"key": func(c *Client) (string, error) {
			tok, _, err := c.ExchangeKey(ctx, "svc:t", "read", key)

			return tok, err
		},
	}
}

const useNonce = `{"error":"use_dpop_nonce","error_description":"a nonce is required"}`

// The token endpoint asks for a nonce with a 400 [RFC 9449 §8]: the request is
// repeated once with it.
func TestATokenNonceChallengeAsA400IsAnswered(t *testing.T) {
	for name, ask := range tokenAsks(t) {
		t.Run(name, func(t *testing.T) {
			c, nonces := challengingTokens(t, 1, http.StatusBadRequest, "n-1", useNonce)

			tok, err := ask(c)
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(tok, "tok"))
			qt.Check(t, qt.DeepEquals(nonces(), []string{"", "n-1"}))
		})
	}
}

// Any other 400 is a refusal, and so is a challenge without a nonce to answer it
// with: neither is repeated. A challenge is repeated once, not twice.
func TestATokenRefusalAsA400IsNotRepeated(t *testing.T) {
	for name, tc := range map[string]struct {
		challenges, status int
		nonce, body        string
		sent               int
	}{
		"another error":        {1, http.StatusBadRequest, "n-1", `{"error":"invalid_grant"}`, 1},
		"the code elsewhere":   {1, http.StatusBadRequest, "n-1", `{"error":"invalid_request","error_description":"use_dpop_nonce"}`, 1},
		"not JSON":             {1, http.StatusBadRequest, "n-1", `use_dpop_nonce`, 1},
		"no nonce":             {1, http.StatusBadRequest, "", useNonce, 1},
		"another status":       {1, http.StatusForbidden, "n-1", useNonce, 1},
		"challenged again":     {2, http.StatusBadRequest, "n-1", useNonce, 2},
		"401 challenged again": {2, http.StatusUnauthorized, "n-1", "", 2},
	} {
		t.Run(name, func(t *testing.T) {
			c, nonces := challengingTokens(t, tc.challenges, tc.status, tc.nonce, tc.body)

			_, err := c.AcquireServiceToken(context.Background(), "svc:t", "read")

			var refused *Error
			qt.Assert(t, qt.IsTrue(errors.As(err, &refused)), qt.Commentf("%v", err))
			qt.Check(t, qt.Equals(refused.Status, tc.status))
			qt.Check(t, qt.Equals(refused.Body, tc.body))
			qt.Check(t, qt.HasLen(nonces(), tc.sent))
		})
	}
}
