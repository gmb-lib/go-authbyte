package authclient

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
)

// A path that differs from the signed one in the case of a letter outside an
// escape is another path: the router tells them apart, so the check does too.
func TestAPathDifferingOnlyInLetterCaseIsRefused(t *testing.T) {
	s := newPathServer(t)

	runRefused(t, s, []pathRow{
		{name: "signed lower, sent upper", wire: itemsPrefix + "ABC", signed: itemsPrefix + "abc"},
		{name: "signed upper, sent lower", wire: itemsPrefix + "abc", signed: itemsPrefix + "ABC"},
	})
}

// A request line in absolute form carries the path after the host. With no path
// the address is the root, and a proof for the root is accepted.
func TestAnAbsoluteFormRequestLineIsComparedLikeAnyOther(t *testing.T) {
	s := newPathServer(t)
	host := strings.TrimPrefix(s.baseURL, "http://")

	t.Run("with a path", func(t *testing.T) {
		wire := "http://" + host + itemsPrefix + "x"

		requireAccepted(t, s, s.callRow(t, pathRow{name: "path", wire: wire, signed: itemsPrefix + "x"}), wire)
	})

	t.Run("with no path", func(t *testing.T) {
		rep := s.callRow(t, pathRow{name: "root", wire: "http://" + host, signed: "/"})

		qt.Assert(t, qt.Equals(rep.status, http.StatusOK))

		got := s.itemCalls()
		qt.Assert(t, qt.IsTrue(len(got) > 0))
		qt.Check(t, qt.Equals(got[len(got)-1], ""))
	})

	t.Run("with no path, a proof for another path", func(t *testing.T) {
		before := s.started.Load()

		rep := s.callRow(t, pathRow{name: "root", wire: "http://" + host, signed: itemsPrefix + "x"})

		requireRefused(t, s, rep, before)
	})

	// The router matches an empty path against no route, so a request line with
	// only a query is answered before any route, and no handler runs.
	t.Run("with only a query", func(t *testing.T) {
		before := s.started.Load()

		rep := s.callRow(t, pathRow{name: "query", wire: "http://" + host + "?a=b", signed: "/"})

		qt.Check(t, qt.Not(qt.Equals(rep.status, http.StatusOK)))
		qt.Check(t, qt.Equals(s.started.Load(), before))
	})
}

// A proof whose own htu holds a fragment or an escape that is not two hex digits
// is refused: only the address of the request is stripped of its query and
// fragment.
func TestAProofWhoseHTUHoldsAFragmentOrABadEscapeIsRefused(t *testing.T) {
	s := newPathServer(t)

	for name, htu := range map[string]string{
		"fragment":         s.baseURL + itemsPrefix + "x#frag",
		"malformed escape": s.baseURL + itemsPrefix + "x%zz",
	} {
		t.Run(name, func(t *testing.T) {
			token := s.token(t)
			before := s.started.Load()

			proof := forgeProof(t, s.caller.dpopKey, http.MethodGet, htu, token)
			rep := sendRaw(t, s, itemsPrefix+"x", "Authorization: DPoP "+token, "DPoP: "+proof)

			requireRefused(t, s, rep, before)
		})
	}
}

// A proof signed for the decoded form of the path it is sent to is refused: the
// router sees the path as it arrived, and so does the check.
func TestAProofForTheDecodedFormOfThePathIsRefused(t *testing.T) {
	s := newPathServer(t)

	runRefused(t, s, []pathRow{
		{name: "encoded question mark", wire: itemsPrefix + "a%3Fx", signed: itemsPrefix + "a"},
		{name: "encoded hash", wire: itemsPrefix + "a%23x", signed: itemsPrefix + "a"},
		{name: "dot part resolved", wire: itemsPrefix + "..", signed: "/api/"},
		{name: "repeated slashes on a route", wire: "/api/wild//b", signed: "/api/wild/b"},
	})

	// Repeated slashes make a path no route matches, so the router answers before
	// the check; either way nothing is served.
	t.Run("repeated slashes", func(t *testing.T) {
		before := s.started.Load()

		rep := s.callRow(t, pathRow{name: "slashes", wire: itemsPrefix + "a//b", signed: itemsPrefix + "a/b"})

		qt.Check(t, qt.Not(qt.Equals(rep.status, http.StatusOK)))
		qt.Check(t, qt.Equals(s.started.Load(), before))
	})
}

// The middleware that lets anonymous callers through refuses a dot path once a
// token is presented, and leaves a request without one alone.
func TestTheOptionalMiddlewareRefusesADotPathWithAToken(t *testing.T) {
	s := newPathServer(t)
	const optional = "/optional/items/"

	runRefused(t, s, []pathRow{
		{name: "dot part", wire: optional + ".."},
		{name: "encoded dot part", wire: optional + "%2e%2e"},
	})
	runAccepted(t, s, []pathRow{{name: "plain name", wire: optional + "x"}})

	t.Run("no token", func(t *testing.T) {
		rep := sendRaw(t, s, optional+"..")

		qt.Assert(t, qt.Equals(rep.status, http.StatusOK))

		got := s.itemCalls()
		qt.Assert(t, qt.IsTrue(len(got) > 0))
		qt.Check(t, qt.Equals(got[len(got)-1], ".."))
	})
}

// The forwarded headers and an escaped path work together.
func TestForwardedHeadersAndAnEscapedPathWorkTogether(t *testing.T) {
	s := newPathServer(t)

	runAccepted(t, s, []pathRow{{
		name:    "named host and an encoded slash",
		wire:    itemsPrefix + "A%2FB",
		signed:  "https://public.example" + itemsPrefix + "A%2FB",
		headers: []string{"X-Forwarded-Proto: https", "X-Forwarded-Host: public.example"},
	}})
}

// The library's own outbound client signs the address its request line carries.
// That client writes a path decoded and escaped again in its own way, so what a
// caller asked for is not always what goes out: the proof must match what goes
// out. The call is made by the function every outbound helper (GetJSON, PostJSON
// and their on-behalf forms) goes through, from a handler of a real application,
// to a real server running the library's middleware.
func TestTheOutboundClientSignsWhatItSends(t *testing.T) {
	s := newPathServer(t)
	s.setRelayToken(s.token(t))

	for _, tc := range []struct{ name, asked, sent string }{
		{"parentheses", "H6(200)", "H6%28200%29"},
		{"comma", "a,b", "a,b"},
		{"percent sign", "50%25", "50%25"},
		{"brackets", "a[1]", "a%5B1%5D"},
		{"space", "A%20B", "A%20B"},
		{"non-ASCII letter", "%C4%93", "%C4%93"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := sendRaw(t, s, "/relay?u="+url.QueryEscape(s.baseURL+itemsPrefix+tc.asked))

			qt.Assert(t, qt.Equals(rep.status, http.StatusOK))

			got := s.itemCalls()
			qt.Assert(t, qt.IsTrue(len(got) > 0))
			qt.Check(t, qt.Equals(got[len(got)-1], tc.sent))
		})
	}

	// An address whose path the client would change in structure is not sent: the
	// call fails with the library's own error, and nothing reaches the server.
	for _, tc := range []struct{ name, asked string }{
		{"encoded slash", "A%2FB"},
		{"dot segment", "x/.."},
		{"encoded dot part", "x/%2e%2e"},
		{"encoded slash beside dots", "..%2Fy"},
		{"repeated slashes", "a//b"},
		{"escape that cannot be decoded", "%zz"},
		{"escaped hyphen", "project%2Dcounts"},
		{"escaped letter", "%41"},
		{"escaped comma", "60%2C3"},
		{"escaped semicolon", "a%3Bb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arrived, started := s.arrived.Load(), s.started.Load()

			rep := sendRaw(t, s, "/relay?u="+url.QueryEscape(s.baseURL+itemsPrefix+tc.asked))

			qt.Check(t, qt.Equals(rep.status, http.StatusBadGateway))
			qt.Check(t, qt.IsTrue(strings.Contains(rep.body, "would change the path")), qt.Commentf("body: %s", rep.body))
			qt.Check(t, qt.Equals(s.arrived.Load(), arrived), qt.Commentf("a request reached the server"))
			qt.Check(t, qt.Equals(s.started.Load(), started))
		})
	}
}

// A query in the address is not part of what is signed, and arrives with the
// request.
func TestTheOutboundClientSendsTheQueryOfAnAddress(t *testing.T) {
	s := newPathServer(t)
	s.setRelayToken(s.token(t))

	rep := sendRaw(t, s, "/relay?u="+url.QueryEscape(s.baseURL+itemsPrefix+"a?x=1"))

	qt.Assert(t, qt.Equals(rep.status, http.StatusOK))

	got := s.itemCalls()
	qt.Assert(t, qt.IsTrue(len(got) > 0))
	qt.Check(t, qt.Equals(got[len(got)-1], "a"))
	qt.Check(t, qt.Equals(s.lastQuery(), "x=1"))
}

// An address with no scheme and host is not sent: the client would join it to a
// base URL after the check.
func TestTheOutboundClientRefusesAnAddressWithNoHost(t *testing.T) {
	s := newPathServer(t)
	s.setRelayToken(s.token(t))

	arrived := s.arrived.Load()

	rep := sendRaw(t, s, "/relay?u="+url.QueryEscape(itemsPrefix+"x"))

	qt.Check(t, qt.Equals(rep.status, http.StatusBadGateway))
	qt.Check(t, qt.IsTrue(strings.Contains(rep.body, "no scheme and host")), qt.Commentf("body: %s", rep.body))
	qt.Check(t, qt.Equals(s.arrived.Load(), arrived))
}
