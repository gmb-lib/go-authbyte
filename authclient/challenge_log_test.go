package authclient

import (
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/dpop"
)

// An error renderer writes its log line while ctx.Error runs, and tells a nonce
// challenge from a refusal by the headers already on the answer. So the gate has
// to set them before it calls ctx.Error.
func TestANonceChallengeIsOnTheAnswerWhenItIsRendered(t *testing.T) {
	issuer := newIssuerStub(t)
	gate, err := New(loadBodyTestConfig(t, issuer.srv.URL))
	qt.Assert(t, qt.IsNil(err))

	caller := newTestClient(t, issuer.srv.URL)

	type answer struct {
		status              int
		nonce, authenticate string
	}

	var rendered []answer

	app := azugo.NewTestApp()
	app.RouterOptions().ErrorHandler = func(ctx *azugo.Context, _ error) bool {
		h := &ctx.Response().Header
		rendered = append(rendered, answer{
			nonce:        string(h.Peek(headerDPoPNonce)),
			authenticate: string(h.Peek(headerWWWAuth)),
		})

		return false
	}
	app.Get("/door", gate.Authenticate()(func(ctx *azugo.Context) { ctx.StatusCode(fasthttp.StatusNoContent) }))
	app.Start(t)
	t.Cleanup(app.Stop)

	ask := func(accessToken, proof string) answer {
		tc := app.TestClient()
		resp, err := tc.Get("/door", tc.WithHost("svc.test"),
			tc.WithHeader(headerAuthorization, "DPoP "+accessToken), tc.WithHeader(headerDPoP, proof))
		qt.Assert(t, qt.IsNil(err))

		defer fasthttp.ReleaseResponse(resp)

		return answer{
			status:       resp.StatusCode(),
			nonce:        string(resp.Header.Peek(headerDPoPNonce)),
			authenticate: string(resp.Header.Peek(headerWWWAuth)),
		}
	}

	proofFor := func(accessToken string) string {
		proof, err := dpop.GenerateProof(caller.dpopKey, "GET", "http://svc.test/door", accessToken, "")
		qt.Assert(t, qt.IsNil(err))

		return proof
	}

	token := signBodyTestToken(t, issuer.key, issuer.srv.URL, caller.Thumbprint())
	challenged := ask(token, proofFor(token))

	qt.Check(t, qt.Equals(challenged.status, fasthttp.StatusUnauthorized))
	qt.Check(t, qt.Not(qt.Equals(challenged.nonce, "")))
	qt.Check(t, qt.Equals(challenged.authenticate, `DPoP error="use_dpop_nonce"`))
	qt.Assert(t, qt.HasLen(rendered, 1))
	qt.Check(t, qt.Equals(rendered[0], answer{nonce: challenged.nonce, authenticate: challenged.authenticate}))

	// A real refusal carries no challenge, and answers as it did.
	expired := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
	})
	expired.Header["kid"] = "k1"
	expired.Header["typ"] = "at+jwt"
	badToken, err := expired.SignedString(issuer.key)
	qt.Assert(t, qt.IsNil(err))

	for name, tc := range map[string]struct {
		token, proof, authenticate string
	}{
		"bad token": {token: badToken, proof: proofFor(badToken)},
		"bad proof": {token: token, proof: "not-a-proof", authenticate: `DPoP error="invalid_dpop_proof"`},
	} {
		t.Run(name, func(t *testing.T) {
			got := ask(tc.token, tc.proof)

			qt.Check(t, qt.Equals(got, answer{status: fasthttp.StatusUnauthorized, authenticate: tc.authenticate}))
			qt.Check(t, qt.Equals(rendered[len(rendered)-1].nonce, ""))
		})
	}
}
