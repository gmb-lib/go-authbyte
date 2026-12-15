package authclient

import (
	"net"
	"strings"
	"testing"

	"azugo.io/azugo"
	"azugo.io/azugo/middleware"
)

// These tests run the real server and send the forwarded headers as a client
// or a proxy would. Every test caller connects from the loopback address, so
// which proxies the server lists decides whether the caller is a trusted proxy:
// a list holding only another address makes it an ordinary sender, a list
// holding the loopback address makes it a listed proxy.

const (
	forwardedPath = "/api/items/one"
	// untrustedPeers is a list that does not hold the loopback address.
	untrustedPeers = "10.255.255.1"
	// listedProxy is the loopback address, listed by itself.
	listedProxy = "127.0.0.1"
)

func hostOf(s *bodyServer) string {
	return strings.TrimPrefix(s.baseURL, "http://")
}

func noNonce(c *Configuration) { c.DPoPNonceEnabled = false }

// An untrusted sender's forwarded headers name no address the proof is compared
// with: a proof signed for the forwarded address is refused, and one signed for
// the address the request really reached passes.
func TestForwardedHeadersFromAnUntrustedPeerAreIgnored(t *testing.T) {
	s := newBodyServerTrusting(t, noNonce, untrustedPeers)

	forwarded := []string{"X-Forwarded-Host: other.example", "X-Forwarded-Proto: https"}

	t.Run("a proof for the forwarded address is refused", func(t *testing.T) {
		runRefused(t, s, []pathRow{{
			name:    "forwarded",
			wire:    forwardedPath,
			signed:  "https://other.example" + forwardedPath,
			headers: forwarded,
		}})
	})

	t.Run("a proof for the address reached passes", func(t *testing.T) {
		runAccepted(t, s, []pathRow{{
			name:    "reached",
			wire:    forwardedPath,
			signed:  "http://" + hostOf(s) + forwardedPath,
			headers: forwarded,
		}})
	})
}

// A proxy the service lists may name the public address.
func TestForwardedHeadersFromAListedProxyAreHonoured(t *testing.T) {
	s := newBodyServerTrusting(t, noNonce, listedProxy)

	headers := []string{"X-Forwarded-Proto: https", "X-Forwarded-Host: public.example"}

	runAccepted(t, s, []pathRow{{
		name:    "public address",
		wire:    forwardedPath,
		signed:  "https://public.example" + forwardedPath,
		headers: headers,
	}})

	// The address the request reached is no longer the one compared.
	runRefused(t, s, []pathRow{{
		name:    "reached address while forwarded",
		wire:    forwardedPath,
		signed:  "http://" + hostOf(s) + forwardedPath,
		headers: headers,
	}})
}

// From a listed proxy the first scheme entry is used, and a scheme that is
// neither http nor https is ignored.
func TestForwardedSchemeFromAListedProxy(t *testing.T) {
	s := newBodyServerTrusting(t, noNonce, listedProxy)

	t.Run("first entry of a list", func(t *testing.T) {
		runAccepted(t, s, []pathRow{{
			name:    "https then http",
			wire:    forwardedPath,
			signed:  "https://" + hostOf(s) + forwardedPath,
			headers: []string{"X-Forwarded-Proto: https, http"},
		}})
	})

	t.Run("upper case is compared without regard to case", func(t *testing.T) {
		runAccepted(t, s, []pathRow{{
			name:    "HTTPS",
			wire:    forwardedPath,
			signed:  "https://" + hostOf(s) + forwardedPath,
			headers: []string{"X-Forwarded-Proto: HTTPS"},
		}})
	})

	t.Run("another scheme is ignored", func(t *testing.T) {
		runAccepted(t, s, []pathRow{{
			name:    "own scheme used",
			wire:    forwardedPath,
			signed:  "http://" + hostOf(s) + forwardedPath,
			headers: []string{"X-Forwarded-Proto: ftp"},
		}})

		runRefused(t, s, []pathRow{{
			name:    "ftp proof",
			wire:    forwardedPath,
			signed:  "ftp://" + hostOf(s) + forwardedPath,
			headers: []string{"X-Forwarded-Proto: ftp"},
		}})
	})
}

// A forwarded host that is more than a host or host:port is ignored, even from a
// listed proxy: it must not shift the path the proof is compared with.
func TestAForwardedHostWithAPathIsIgnored(t *testing.T) {
	s := newBodyServerTrusting(t, noNonce, listedProxy)

	headers := []string{"X-Forwarded-Host: pub.example/x"}

	runRefused(t, s, []pathRow{{
		name:    "proof for the shifted path",
		wire:    forwardedPath,
		signed:  "http://pub.example/x" + forwardedPath,
		headers: headers,
	}})

	runAccepted(t, s, []pathRow{{
		name:    "proof for the address reached",
		wire:    forwardedPath,
		signed:  "http://" + hostOf(s) + forwardedPath,
		headers: headers,
	}})

	// A host with a port is a host.
	runAccepted(t, s, []pathRow{{
		name:    "host with a port",
		wire:    forwardedPath,
		signed:  "http://pub.example:8443" + forwardedPath,
		headers: []string{"X-Forwarded-Host: pub.example:8443"},
	}})
}

// The framework's real-address middleware, which every service runs first, makes
// the client's address the request's address when the proxy is trusted. The
// proxy is still the one judged: it is listed by its address, the client is not
// listed, and the proof is compared with the forwarded public address.
func TestAListedProxyIsTrustedBehindTheRealAddressMiddleware(t *testing.T) {
	s := newBodyServerWith(t, noNonce, listedProxy, middleware.RealIP)

	runAccepted(t, s, []pathRow{{
		name:   "public address",
		wire:   forwardedPath,
		signed: "https://public.example" + forwardedPath,
		headers: []string{
			"X-Forwarded-For: 203.0.113.9",
			"X-Forwarded-Proto: https",
			"X-Forwarded-Host: public.example",
		},
	}})
}

// setRemoteToListed is a stand-in for the real-address middleware behind a proxy
// that passes a client's X-Real-IP through: it makes the request's own address
// the listed one, whatever the connection is.
func setRemoteToListed(next azugo.RequestHandler) azugo.RequestHandler {
	return func(ctx *azugo.Context) {
		ctx.Context().SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP(untrustedPeers)})
		next(ctx)
	}
}

// A header cannot make a sender a trusted proxy. The request's address is set to
// the listed proxy's, as the framework's middleware does for a client address a
// proxy passed through, while the connection itself comes from an address that is
// not listed: the connection is the one judged, so the forwarded values are
// ignored.
func TestARealAddressHeaderDoesNotSwitchTrustOn(t *testing.T) {
	s := newBodyServerWith(t, noNonce, untrustedPeers, setRemoteToListed)

	runRefused(t, s, []pathRow{{
		name:   "forwarded address named by the client",
		wire:   forwardedPath,
		signed: "https://public.example" + forwardedPath,
		headers: []string{
			"X-Real-IP: " + untrustedPeers,
			"X-Forwarded-For: " + untrustedPeers,
			"X-Forwarded-Proto: https",
			"X-Forwarded-Host: public.example",
		},
	}})

	runAccepted(t, s, []pathRow{{
		name:   "address reached",
		wire:   forwardedPath,
		signed: "http://" + hostOf(s) + forwardedPath,
		headers: []string{
			"X-Real-IP: " + untrustedPeers,
			"X-Forwarded-Proto: https",
			"X-Forwarded-Host: public.example",
		},
	}})
}

// "*" trusts every sender, so the forwarded values are honoured from any peer.
func TestForwardedHeadersAreHonouredWhenEverySenderIsTrusted(t *testing.T) {
	s := newBodyServerTrusting(t, noNonce, "*")

	headers := []string{"X-Forwarded-Proto: https", "X-Forwarded-Host: public.example"}

	runAccepted(t, s, []pathRow{{
		name:    "public address",
		wire:    forwardedPath,
		signed:  "https://public.example" + forwardedPath,
		headers: headers,
	}})

	runRefused(t, s, []pathRow{{
		name:    "reached address",
		wire:    forwardedPath,
		signed:  "http://" + hostOf(s) + forwardedPath,
		headers: headers,
	}})
}

// A listed network trusts the peers inside it and no others.
func TestForwardedHeadersFollowAListedNetwork(t *testing.T) {
	headers := []string{"X-Forwarded-Proto: https", "X-Forwarded-Host: public.example"}

	t.Run("the peer is inside the network", func(t *testing.T) {
		s := newBodyServerTrusting(t, noNonce, "127.0.0.0/8")

		runAccepted(t, s, []pathRow{{
			name:    "public address",
			wire:    forwardedPath,
			signed:  "https://public.example" + forwardedPath,
			headers: headers,
		}})
	})

	t.Run("the peer is outside the network", func(t *testing.T) {
		s := newBodyServerTrusting(t, noNonce, "10.0.0.0/8")

		runRefused(t, s, []pathRow{{
			name:    "public address",
			wire:    forwardedPath,
			signed:  "https://public.example" + forwardedPath,
			headers: headers,
		}})

		runAccepted(t, s, []pathRow{{
			name:    "reached address",
			wire:    forwardedPath,
			signed:  "http://" + hostOf(s) + forwardedPath,
			headers: headers,
		}})
	})
}

func TestIsHostPort(t *testing.T) {
	accepted := []string{
		"example.com", "host:443", "[::1]", "[::1]:8443", "[2001:db8::1]:443",
		"192.0.2.1:8080", "xn--e1afmkfd.example", "a", "my-host.example:65535", "a:1",
	}

	for _, h := range accepted {
		if !isHostPort(h) {
			t.Errorf("isHostPort(%q) = false, want true", h)
		}
	}

	rejected := []string{
		"", ":443", "a:1:2", "::1", "a<b>", `a"b`, "a:", "pub.example/x", "pub.example?q=1",
		"pub.example#f", "user@pub.example", "a b", "a:0", "a:65536", "a:80a", "a:-1",
		"[::1", "[::1]x", "[::1]:", "[example.com]", "[1.2.3.4]", "[::1]:0", "a_b.example", "a,b",
	}

	for _, h := range rejected {
		if isHostPort(h) {
			t.Errorf("isHostPort(%q) = true, want false", h)
		}
	}
}
