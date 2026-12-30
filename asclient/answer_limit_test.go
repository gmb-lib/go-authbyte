package asclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
)

// An answer of the Auth Service is read up to 8 MiB. A longer one is an error,
// never the part that fitted.
func TestAnAnswerOverTheLimitIsRefusedWhole(t *testing.T) {
	const limit = 8 << 20

	for name, tc := range map[string]struct {
		size int
		over bool
	}{
		"at the limit":   {size: limit},
		"a byte over it": {size: limit + 1, over: true},
	} {
		t.Run(name, func(t *testing.T) {
			// A token answer padded with space, so a cut one would still decode.
			answer := `{"access_token":"tok"}`
			answer += strings.Repeat(" ", tc.size-len(answer))

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(answer))
			}))
			defer srv.Close()

			key, err := GenerateKey()
			qt.Assert(t, qt.IsNil(err))

			tokens, err := New(srv.URL, srv.URL, "client-1", "https://app/callback").
				Refresh(context.Background(), key, "refresh-1")

			if !tc.over {
				qt.Assert(t, qt.IsNil(err))
				qt.Check(t, qt.Equals(tokens.AccessToken, "tok"))

				return
			}

			var refused *Error
			qt.Check(t, qt.ErrorMatches(err, `asclient: the answer is longer than 8388608 bytes`))
			qt.Check(t, qt.IsFalse(errors.As(err, &refused)))
			qt.Check(t, qt.IsNil(tokens))
		})
	}
}
