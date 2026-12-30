package asclient

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-quicktest/qt"
)

// The Auth Service asks for a nonce at its token endpoint with a 400
// [RFC 9449 §8]: every request is repeated once with it. Any other 400, and a challenge
// with no nonce to answer it with, is the answer.
func TestANonceChallengeAsA400IsAnswered(t *testing.T) {
	const useNonce = `{"error":"use_dpop_nonce"}`

	calls := map[string]func(c *Client, key *ecdsa.PrivateKey) error{
		"code exchange": func(c *Client, key *ecdsa.PrivateKey) error {
			_, err := c.ExchangeCode(context.Background(), key, "code-1", "verifier-1")

			return err
		},
		"refresh": func(c *Client, key *ecdsa.PrivateKey) error {
			_, err := c.Refresh(context.Background(), key, "refresh-1")

			return err
		},
		"revoke": func(c *Client, key *ecdsa.PrivateKey) error {
			return c.Revoke(context.Background(), key, "refresh-1")
		},
	}

	for name, tc := range map[string]struct {
		challenges  int
		nonce, body string
		sent        []string
		refused     bool
	}{
		"challenge":        {challenges: 1, nonce: "n-1", body: useNonce, sent: []string{"", "n-1"}},
		"challenged again": {challenges: 2, nonce: "n-1", body: useNonce, sent: []string{"", "n-1"}, refused: true},
		"another error":    {challenges: 1, nonce: "n-1", body: `{"error":"invalid_grant"}`, sent: []string{""}, refused: true},
		"no nonce":         {challenges: 1, body: useNonce, sent: []string{""}, refused: true},
	} {
		for callName, call := range calls {
			t.Run(name+"/"+callName, func(t *testing.T) {
				var sent []string

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					sent = append(sent, proofNonce(t, r.Header.Get("DPoP")))

					if len(sent) <= tc.challenges {
						if tc.nonce != "" {
							w.Header().Set("DPoP-Nonce", tc.nonce)
						}

						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(tc.body))

						return
					}

					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
				}))
				defer srv.Close()

				key, err := GenerateKey()
				qt.Assert(t, qt.IsNil(err))

				err = call(New(srv.URL, srv.URL, "client-1", "https://app/callback"), key)

				if tc.refused {
					var refused *Error
					qt.Assert(t, qt.IsTrue(errors.As(err, &refused)), qt.Commentf("%v", err))
					qt.Check(t, qt.Equals(refused.Status, http.StatusBadRequest))
					qt.Check(t, qt.Equals(refused.Body, tc.body))
				} else {
					qt.Check(t, qt.IsNil(err))
				}

				qt.Check(t, qt.DeepEquals(sent, tc.sent))
			})
		}
	}
}
