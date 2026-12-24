package jwks_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"azugo.io/azugo"

	"github.com/gmb-lib/go-authbyte/internal/outbound/outboundtest"
	"github.com/gmb-lib/go-authbyte/jwks"
)

func recordedFetch(t *testing.T, check func(t *testing.T, d *outboundtest.Dialled, call func(*azugo.Context) error)) {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	t.Cleanup(srv.Close)

	for name, form := range outboundtest.Forms {
		t.Run(name, func(t *testing.T) {
			d := &outboundtest.Dialled{}
			// No interval between refreshes, so an unknown kid always fetches.
			c := jwks.New(srv.URL, time.Minute, jwks.WithHTTPClient(d.Client()), jwks.WithMinRefreshInterval(0))

			check(t, d, func(ctx *azugo.Context) error {
				cx, cancel := form(ctx)
				defer cancel()

				if _, err := c.Key(cx, "unknown"); !errors.Is(err, jwks.ErrUnknownKey) {
					return err
				}

				return nil
			})
		})
	}
}

func TestADialNeverReadsALaterRequest(t *testing.T) {
	recordedFetch(t, outboundtest.LaterRequests)
}

func TestDialsReadLateUnderLoad(t *testing.T) {
	recordedFetch(t, outboundtest.ConcurrentLateReads)
}
