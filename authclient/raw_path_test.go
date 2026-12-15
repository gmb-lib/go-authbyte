package authclient

import (
	"bufio"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gmb-lib/go-authbyte/dpop"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-quicktest/qt"
	"github.com/golang-jwt/jwt/v5"
)

// These tests send the request line to a real web server exactly as written,
// over a plain connection, because an HTTP client may tidy a path before it goes
// out. The server runs with the nonce off, so that a request is answered or
// refused on its own and not first challenged; the nonce is tested elsewhere.

const itemsPrefix = "/api/items/"

// rawReply is the status line and the headers of an answer.
type rawReply struct {
	status int
	header http.Header
	body   string
}

// pathRow is one request: the path as it is put on the request line, and what
// the caller signed. signed is a path, or a whole address when it starts with
// "http"; empty means the path that is sent. method is the method the proof is
// signed for; empty means GET.
type pathRow struct {
	name   string
	wire   string
	signed string
	method string
	// headers are further request headers.
	headers []string
}

func newPathServer(t *testing.T) *bodyServer {
	t.Helper()

	return newBodyServer(t, func(c *Configuration) { c.DPoPNonceEnabled = false })
}

// sendRaw writes a GET request line with target as given, then the headers, over
// a plain connection and reads the answer's status and headers back.
func sendRaw(t *testing.T, s *bodyServer, target string, headers ...string) rawReply {
	t.Helper()

	host := strings.TrimPrefix(s.baseURL, "http://")

	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	qt.Assert(t, qt.IsNil(err))

	defer func() { _ = conn.Close() }()

	qt.Assert(t, qt.IsNil(conn.SetDeadline(time.Now().Add(10*time.Second))))

	var req strings.Builder

	req.WriteString("GET " + target + " HTTP/1.1\r\n")
	req.WriteString("Host: " + host + "\r\n")

	for _, h := range headers {
		req.WriteString(h + "\r\n")
	}

	req.WriteString("Connection: close\r\n\r\n")

	_, err = io.WriteString(conn, req.String())
	qt.Assert(t, qt.IsNil(err))

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	qt.Assert(t, qt.IsNil(err))

	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	return rawReply{status: resp.StatusCode, header: resp.Header, body: string(body)}
}

// callRow sends the row with a proof made by the library for the address the row
// says was signed.
func (s *bodyServer) callRow(t *testing.T, r pathRow) rawReply {
	t.Helper()

	signed := r.signed
	if signed == "" {
		signed = r.wire
	}

	if !strings.Contains(signed, "://") {
		signed = s.baseURL + signed
	}

	method := r.method
	if method == "" {
		method = http.MethodGet
	}

	token := s.token(t)

	proof, err := dpop.GenerateProof(s.caller.dpopKey, method, signed, token, "")
	qt.Assert(t, qt.IsNil(err))

	return sendRaw(t, s, r.wire, append([]string{"Authorization: DPoP " + token, "DPoP: " + proof}, r.headers...)...)
}

// paramOf is the route parameter a request target carries, as it arrived.
func paramOf(wire string) string {
	p := wire
	if i := strings.Index(p, "/items/"); i >= 0 {
		p = p[i+len("/items/"):]
	}

	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}

	return p
}

func requireAccepted(t *testing.T, s *bodyServer, rep rawReply, wire string) {
	t.Helper()

	qt.Assert(t, qt.Equals(rep.status, http.StatusOK))

	got := s.itemCalls()
	qt.Assert(t, qt.IsTrue(len(got) > 0))
	qt.Check(t, qt.Equals(got[len(got)-1], paramOf(wire)))
}

func requireRefused(t *testing.T, s *bodyServer, rep rawReply, before int32) {
	t.Helper()

	qt.Assert(t, qt.Equals(rep.status, http.StatusUnauthorized))
	qt.Check(t, qt.Equals(rep.header.Get(headerWWWAuth), `DPoP error="invalid_dpop_proof"`))
	qt.Check(t, qt.Equals(s.started.Load(), before), qt.Commentf("the route was reached"))
}

func runAccepted(t *testing.T, s *bodyServer, rows []pathRow) {
	t.Helper()

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			requireAccepted(t, s, s.callRow(t, r), r.wire)
		})
	}
}

func runRefused(t *testing.T, s *bodyServer, rows []pathRow) {
	t.Helper()

	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			before := s.started.Load()

			requireRefused(t, s, s.callRow(t, r), before)
		})
	}
}

var forgedProofs atomic.Int64

// forgeProof signs a proof with key for any htu at all, including one the
// library's own generator would not accept or would rewrite.
func forgeProof(t *testing.T, key *ecdsa.PrivateKey, method, htu, accessToken string) string {
	t.Helper()

	raw, err := (&jose.JSONWebKey{Key: &key.PublicKey}).MarshalJSON()
	qt.Assert(t, qt.IsNil(err))

	var jwk map[string]any

	qt.Assert(t, qt.IsNil(json.Unmarshal(raw, &jwk)))

	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"jti": fmt.Sprintf("forged-%d-%d", time.Now().UnixNano(), forgedProofs.Add(1)),
		"iat": time.Now().Unix(),
		"htm": method,
		"htu": htu,
		"ath": dpop.AccessTokenHash(accessToken),
	})
	tok.Header["typ"] = dpop.HeaderType
	tok.Header["jwk"] = jwk

	signed, err := tok.SignedString(key)
	qt.Assert(t, qt.IsNil(err))

	return signed
}

// A path part holding an encoded slash or an encoded percent sign is the same
// part on both sides of the check.
func TestAPathPartWithAnEncodedSlashOrPercentIsAccepted(t *testing.T) {
	s := newPathServer(t)

	runAccepted(t, s, []pathRow{
		{name: "encoded slash", wire: itemsPrefix + "A%2FB"},
		{name: "encoded percent", wire: itemsPrefix + "50%25"},
	})
}

// A part holding any of the characters a path writes in more than one way is
// accepted however the caller writes it, as long as it signs what it sends.
func TestAPathPartWithPunctuationIsAcceptedHoweverItIsWritten(t *testing.T) {
	s := newPathServer(t)

	var rows []pathRow

	for _, c := range []string{"(", ")", ";", ",", "?", "#", "!", "'", "*", "[", "]"} {
		esc := url.PathEscape(c)
		rows = append(rows,
			pathRow{name: "escaped " + esc, wire: itemsPrefix + "H6" + esc + "200"},
			pathRow{name: "escaped beside a space " + esc, wire: itemsPrefix + "H6%20" + esc + "200"},
		)
	}

	for _, c := range []string{"(", ")", ";", ",", "!", "'", "*", "[", "]"} {
		rows = append(rows,
			pathRow{name: "raw " + c, wire: itemsPrefix + "H6" + c + "200"},
			pathRow{name: "raw beside a space " + c, wire: itemsPrefix + "H6%20" + c + "200"},
		)
	}

	runAccepted(t, s, rows)
}

// Control: what was accepted before is accepted still.
func TestAPathPartWithASpaceOrLetterOrSignThatPassedStillPasses(t *testing.T) {
	s := newPathServer(t)

	rows := []pathRow{
		{name: "space", wire: itemsPrefix + "A%20B"},
		{name: "non-ASCII letter", wire: itemsPrefix + "A%C4%93B"},
	}

	for _, c := range []string{"+", ":", "@", "&", "=", "$", "~", `"`} {
		rows = append(rows, pathRow{name: "sign " + c, wire: itemsPrefix + "A" + url.PathEscape(c) + "B"})
	}

	runAccepted(t, s, rows)
}

// Control: a proof for another address is refused, as it always was.
func TestAProofForAnotherAddressIsRefused(t *testing.T) {
	s := newPathServer(t)
	port := strings.TrimPrefix(s.baseURL, "http://")

	runRefused(t, s, []pathRow{
		{name: "one character different", wire: itemsPrefix + "x", signed: itemsPrefix + "y"},
		{name: "signed with a slash, sent encoded", wire: itemsPrefix + "A%2FB", signed: itemsPrefix + "A/B"},
		{name: "signed encoded, sent with a slash", wire: itemsPrefix + "A/B", signed: itemsPrefix + "A%2FB"},
		{name: "another host", wire: itemsPrefix + "x", signed: "http://other.example" + itemsPrefix + "x"},
		{name: "another scheme", wire: itemsPrefix + "x", signed: "https://" + port + itemsPrefix + "x"},
		{name: "another method", wire: itemsPrefix + "x", method: http.MethodPost},
	})
}

// The two hex digits of an escape are the same whatever their case.
func TestEscapeHexDigitsAreComparedWithoutRegardToCase(t *testing.T) {
	s := newPathServer(t)

	runAccepted(t, s, []pathRow{
		{name: "signed lower, sent upper", wire: itemsPrefix + "A%2FB", signed: itemsPrefix + "A%2fB"},
		{name: "signed upper, sent lower", wire: itemsPrefix + "A%2fB", signed: itemsPrefix + "A%2FB"},
		{name: "letter signed lower, sent upper", wire: itemsPrefix + "%C4%93", signed: itemsPrefix + "%c4%93"},
		{name: "letter signed upper, sent lower", wire: itemsPrefix + "%c4%93", signed: itemsPrefix + "%C4%93"},
	})
}

// An escape is not the character it stands for: the router sends them to
// different routes, so the check keeps them apart.
func TestAnEscapeIsNotTheCharacterItStandsFor(t *testing.T) {
	s := newPathServer(t)

	runRefused(t, s, []pathRow{
		{name: "signed letter, sent escaped", wire: itemsPrefix + "%41", signed: itemsPrefix + "A"},
		{name: "signed escaped, sent letter", wire: itemsPrefix + "A", signed: itemsPrefix + "%41"},
		{name: "signed bracket, sent escaped", wire: itemsPrefix + "H6%28200%29", signed: itemsPrefix + "H6(200)"},
		{name: "signed escaped, sent bracket", wire: itemsPrefix + "H6(200)", signed: itemsPrefix + "H6%28200%29"},
	})
}

// Control: a query and a fragment on the request line do not count; the proof
// is made without them. A proof made by the library never holds a query, even
// when it is given an address with one.
func TestAQueryAndAFragmentAreIgnored(t *testing.T) {
	s := newPathServer(t)

	runAccepted(t, s, []pathRow{
		{name: "query on the request", wire: itemsPrefix + "x?a=b", signed: itemsPrefix + "x"},
		{name: "query given to the generator", wire: itemsPrefix + "x", signed: itemsPrefix + "x?a=b"},
	})
}

// A fragment never belongs in a request line (RFC 9112 §3.2: the origin form is
// a path and an optional query), and the HTTP server refuses one with 400 before
// any handler runs, so the gate is never asked about it.
func TestAFragmentOnTheRequestLineIsRefusedBeforeTheGate(t *testing.T) {
	s := newPathServer(t)
	token := s.token(t)
	before := s.started.Load()

	proof := forgeProof(t, s.caller.dpopKey, http.MethodGet, s.baseURL+itemsPrefix+"x", token)
	rep := sendRaw(t, s, itemsPrefix+"x?a=b#frag", "Authorization: DPoP "+token, "DPoP: "+proof)

	qt.Check(t, qt.Equals(rep.status, http.StatusBadRequest))
	qt.Check(t, qt.Equals(s.started.Load(), before))
}

// Control: a proof whose own htu holds a query is refused, as before: the
// query is dropped from the request's address only.
func TestAProofWhoseHTUHoldsAQueryIsRefused(t *testing.T) {
	s := newPathServer(t)
	token := s.token(t)
	before := s.started.Load()

	proof := forgeProof(t, s.caller.dpopKey, http.MethodGet, s.baseURL+itemsPrefix+"x?a=b", token)
	rep := sendRaw(t, s, itemsPrefix+"x", "Authorization: DPoP "+token, "DPoP: "+proof)

	requireRefused(t, s, rep, before)
}

// Control: the address a gateway names is the one compared.
func TestTheAddressAGatewayNamesIsTheOneCompared(t *testing.T) {
	s := newPathServer(t)
	public := "https://public.example" + itemsPrefix + "x"
	named := []string{"X-Forwarded-Proto: https", "X-Forwarded-Host: public.example"}
	list := []string{"X-Forwarded-Proto: https, http", "X-Forwarded-Host: public.example, other.example"}

	runAccepted(t, s, []pathRow{
		{name: "named by the gateway", wire: itemsPrefix + "x", signed: public, headers: named},
		{name: "named as a list", wire: itemsPrefix + "x", signed: public, headers: list},
	})
	runRefused(t, s, []pathRow{
		{name: "signed for the loopback address", wire: itemsPrefix + "x", headers: named},
	})
}

var (
	dotParts = []string{
		".", "..", "%2e%2e", "%2E", ".%2e", "..%2Fy", "a%2F..%2Fy", "a%2F.", "%2e.", "%2E%2E", "%2F..",
	}
	notDots = []string{"...", "a..b", ".a", "..a", "%252e%252e", "%5C..", "..;", "a%2F%2Fb"}
)

// A path with a dot part is refused, whatever was signed for it.
func TestAPathWithADotPartIsRefused(t *testing.T) {
	s := newPathServer(t)

	var rows []pathRow
	for _, p := range dotParts {
		rows = append(rows, pathRow{name: p, wire: itemsPrefix + p})
	}

	rows = append(rows, pathRow{
		name: "dot part before a query", wire: itemsPrefix + "..?q=1", signed: itemsPrefix + "..",
	})

	runRefused(t, s, rows)
}

// Control: a piece that only looks like a dot part is a name like any other.
func TestAPathPartThatOnlyLooksLikeADotPartIsAccepted(t *testing.T) {
	s := newPathServer(t)

	var rows []pathRow
	for _, p := range notDots {
		rows = append(rows, pathRow{name: p, wire: itemsPrefix + p})
	}

	runAccepted(t, s, rows)
}

// A token that is not bound to a key is checked for the dot part too.
func TestADotPartIsRefusedForATokenThatIsNotBound(t *testing.T) {
	s := newBodyServer(t, func(c *Configuration) {
		c.DPoPNonceEnabled = false
		c.RequireDPoP = false
	})
	token := signBodyTestToken(t, s.issuer.key, s.issuer.srv.URL, "")

	t.Run("plain name", func(t *testing.T) {
		requireAccepted(t, s, sendRaw(t, s, itemsPrefix+"x", "Authorization: DPoP "+token), itemsPrefix+"x")
	})

	t.Run("dot part", func(t *testing.T) {
		before := s.started.Load()

		requireRefused(t, s, sendRaw(t, s, itemsPrefix+"..", "Authorization: DPoP "+token), before)
	})
}

// A path whose escapes cannot be decoded is refused for a token that is not
// bound too, alone or beside a dot part, and its route is not reached.
func TestAMalformedEscapeIsRefusedForATokenThatIsNotBound(t *testing.T) {
	s := newBodyServer(t, func(c *Configuration) {
		c.DPoPNonceEnabled = false
		c.RequireDPoP = false
	})
	token := signBodyTestToken(t, s.issuer.key, s.issuer.srv.URL, "")

	for _, p := range []string{"../%zz", "%zz", "%", "a/%2"} {
		t.Run(p, func(t *testing.T) {
			before := s.started.Load()

			requireRefused(t, s, sendRaw(t, s, itemsPrefix+p, "Authorization: DPoP "+token), before)
		})
	}
}

// An escape that is not two hex digits makes the address malformed: refused.
func TestAMalformedEscapeIsRefused(t *testing.T) {
	s := newPathServer(t)

	for _, p := range []string{"%zz", "%2", "%", "../%zz"} {
		t.Run(p, func(t *testing.T) {
			token := s.token(t)
			before := s.started.Load()

			proof := forgeProof(t, s.caller.dpopKey, http.MethodGet, s.baseURL+itemsPrefix+p, token)
			rep := sendRaw(t, s, itemsPrefix+p, "Authorization: DPoP "+token, "DPoP: "+proof)

			requireRefused(t, s, rep, before)
		})
	}
}
