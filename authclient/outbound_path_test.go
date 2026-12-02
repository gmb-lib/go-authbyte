package authclient

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/go-quicktest/qt"
)

// An address with no scheme and host is refused, whatever its path.
func TestCheckPathKeptRefusesAnAddressWithNoHost(t *testing.T) {
	for _, address := range []string{"/api/items/x", "api/items/x", "", "/api/items/x?a=b"} {
		t.Run(address, func(t *testing.T) {
			qt.Check(t, qt.ErrorIs(checkPathKept(address), errAddressNotAbsolute))
		})
	}
}

// Every helper refuses such an address before it asks for a token: the token
// endpoint is not called.
func TestTheHelpersRefuseARestructuredPathBeforeAskingForAToken(t *testing.T) {
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)
	address := "http://h/api/items/A%2FB"

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"GetJSON", func() error { return c.GetJSON(nil, "svc:t", "s", address, nil) }},
		{"PostJSON", func() error { return c.PostJSON(nil, "svc:t", "s", address, struct{}{}, nil) }},
		{"GetJSONOnBehalf", func() error {
			return c.GetJSONOnBehalf(nil, "svc:t", "s", "sub:p", "tok", address, nil)
		}},
		{"PostJSONOnBehalf", func() error {
			return c.PostJSONOnBehalf(nil, "svc:t", "s", "sub:p", "tok", address, struct{}{}, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()

			qt.Check(t, qt.IsTrue(errors.Is(err, errPathChanged)))
			qt.Check(t, qt.Equals(hits.Load(), int32(0)), qt.Commentf("the token endpoint was called"))
		})
	}
}

// The comparison reads each path as pieces split on "/" as written, each decoded
// once: a difference of spelling keeps the pieces, a difference of structure
// does not.
func TestAnAddressKeepsItsPathPieces(t *testing.T) {
	for _, tc := range []struct {
		name, asked, wire string
		same              bool
	}{
		{"same", "/api/items/x", "/api/items/x", true},
		{"parentheses spelled another way", "/api/items/H6(200)", "/api/items/H6%28200%29", true},
		{"brackets spelled another way", "/api/items/a[1]", "/api/items/a%5B1%5D", true},
		{"percent", "/api/items/50%25", "/api/items/50%25", true},
		{"empty path is the root", "", "/", true},
		{"encoded slash became a separator", "/api/items/A%2FB", "/api/items/A/B", false},
		{"dot segment resolved", "/api/items/x/..", "/api/items/", false},
		{"encoded dot part resolved", "/api/items/x/%2e%2e", "/api/items/", false},
		{"encoded slash beside dots", "/api/items/..%2Fy", "/api/items/y", false},
		{"repeated slashes merged", "/api/items/a//b", "/api/items/a/b", false},
		{"a piece that cannot be decoded", "/api/items/%zz", "/api/items/%25zz", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qt.Check(t, qt.Equals(samePieces(tc.asked, tc.wire), tc.same))
		})
	}
}

// checkPathKept reads the address the way the client does and refuses what it
// would restructure, without sending anything.
func TestCheckPathKeptRefusesWhatTheClientWouldRestructure(t *testing.T) {
	for _, tc := range []struct {
		address string
		kept    bool
	}{
		{"http://h/api/items/x", true},
		{"http://h/api/items/H6(200)", true},
		{"http://h/api/items/a,b?q=1", true},
		{"http://h", true},
		{"http://h/api/items/A%2FB", false},
		{"http://h/api/items/x/..", false},
		{"http://h/api/items/..%2Fy", false},
		{"http://h/api/items/a//b", false},
		{"http://h/api/items/x/%2e%2e/y", false},
		{"http://h/api/items/project%2Dcounts", false},
		{"http://h/api/items/%41", false},
		{"http://h/api/items/60%2C3", false},
		{"http://h/api/items/a%3Bb", false},
		{"http://h/api/items/a%2fb", false},
		{"http://h/api/items/A%20B", true},
		{"http://h/api/items/%C4%93", true},
		{"http://h/api/items/%c4%93", true},
		{"http://h/api/items/a%3Fb", true},
		{"http://h/api/items/50%25", true},
	} {
		t.Run(tc.address, func(t *testing.T) {
			err := checkPathKept(tc.address)

			if tc.kept {
				qt.Check(t, qt.IsNil(err))
			} else {
				qt.Check(t, qt.ErrorIs(err, errPathChanged))
			}
		})
	}
}
