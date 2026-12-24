package authclient

import (
	"testing"
	"time"

	"github.com/gmb-lib/go-authbyte/claims"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/valyala/fasthttp"
)

// mintTyped mints a token that is in order in everything but, perhaps, the type
// its header names; a nil typ leaves the header without one.
func (s *issuerStub) mintTyped(t *testing.T, typ any, kid string) string {
	t.Helper()

	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims.Claims{RegisteredClaims: jwt.RegisteredClaims{
		Issuer:    s.srv.URL,
		Subject:   "sub:person",
		Audience:  jwt.ClaimStrings{"app-one"},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
	}})
	tok.Header["kid"] = kid

	if typ == nil {
		delete(tok.Header, "typ")
	} else {
		tok.Header["typ"] = typ
	}

	signed, err := tok.SignedString(s.key)
	qt.Assert(t, qt.IsNil(err))

	return signed
}

// atTheDoor sends token to a route behind the middleware and answers the status.
func atTheDoor(t *testing.T, mw azugo.RequestHandlerFunc, token string) int {
	t.Helper()

	app := azugo.NewTestApp()
	app.Start(t)
	t.Cleanup(app.Stop)

	app.Use(mw)
	app.Get("/x", func(ctx *azugo.Context) { ctx.StatusCode(fasthttp.StatusNoContent) })

	resp, err := app.TestClient().Get("/x", app.TestClient().WithHeader("Authorization", "Bearer "+token))
	qt.Assert(t, qt.IsNil(err))

	defer fasthttp.ReleaseResponse(resp)

	return resp.StatusCode()
}

// Only a token typed as an access token passes [RFC 9068 §4]; an ID token is
// signed with the same key and typed JWT.
func TestOnlyATokenTypedAsAnAccessTokenPassesTheDoor(t *testing.T) {
	s := newIssuerStub(t)
	c := s.client(t)

	for _, typ := range []string{"at+jwt", "AT+JWT", "application/at+jwt", "Application/AT+JWT"} {
		status := atTheDoor(t, c.Authenticate(), s.mintTyped(t, typ, "k1"))
		qt.Check(t, qt.Equals(status, fasthttp.StatusNoContent), qt.Commentf("typ %q", typ))
	}

	// "JWT" is what an ID token is typed.
	for _, typ := range []any{"JWT", nil, "", "dpop+jwt", "at+jwtx", "text/at+jwt", 7} {
		for name, mw := range map[string]azugo.RequestHandlerFunc{"required": c.Authenticate(), "optional": c.TryAuthenticate()} {
			status := atTheDoor(t, mw, s.mintTyped(t, typ, "k1"))
			qt.Check(t, qt.Equals(status, fasthttp.StatusUnauthorized), qt.Commentf("%s, typ %#v", name, typ))
		}
	}
}

// A key set that cannot be fetched says nothing about the token: the door stays
// closed and answers for the outage, both on the failing fetch and while the
// next one waits.
func TestTheDoorAnswersUnavailableWhileTheKeySetCannotBeRefreshed(t *testing.T) {
	s := newIssuerStub(t)
	c := s.client(t)
	s.srv.Close()

	for _, when := range []string{"the failing fetch", "the wait before the next"} {
		status := atTheDoor(t, c.Authenticate(), s.mintTyped(t, "at+jwt", "k1"))
		qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", when))
	}
}

// A key the issuer was asked for and does not publish stays a bad token.
func TestTheDoorRefusesAKeyTheIssuerDoesNotPublish(t *testing.T) {
	s := newIssuerStub(t)
	c := s.client(t)

	for range 2 {
		status := atTheDoor(t, c.Authenticate(), s.mintTyped(t, "at+jwt", "unpublished"))
		qt.Check(t, qt.Equals(status, fasthttp.StatusUnauthorized))
	}
}
