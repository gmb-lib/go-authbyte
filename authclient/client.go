package authclient

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gmb-lib/go-authbyte/claims"
	"github.com/gmb-lib/go-authbyte/dpop"
	"github.com/gmb-lib/go-authbyte/jwks"
	"github.com/gmb-lib/go-authbyte/nonce"
	"github.com/gmb-lib/go-authbyte/replay"

	"azugo.io/azugo"
	"azugo.io/azugo/user"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// defaultCallTimeout is the ceiling of a call that takes none of its own.
const defaultCallTimeout = 15 * time.Second

// Client is the in-process auth-client. One instance per service holds the
// cached JWKS, the jti replay store, the server-nonce issuer, this service's
// own ephemeral DPoP key, and a per-audience cache of acquired service tokens.
type Client struct {
	cfg    *Configuration
	jwks   *jwks.Client
	replay replay.Store
	nonce  *nonce.Issuer

	// dpopKey is this service's own DPoP key, used to sign proofs on outbound
	// calls. Ephemeral and per-pod.
	dpopKey *ecdsa.PrivateKey
	// jkt is dpopKey's JWK thumbprint (RFC 7638), what a token bound to it
	// carries as cnf.jkt.
	jkt string

	tokenURL string
	httpc    *http.Client
	// httpcNoTimeout shares the transport but carries no client-level timeout;
	// used by the *WithTimeout call variants and the streamed calls, where the
	// per-call context deadline is the only ceiling. Never used without a deadline.
	httpcNoTimeout *http.Client
	// callTimeout is the ceiling over one whole GetJSON or PostJSON call, in
	// either form: the token and both attempts. They go through the framework's
	// client, which has no limit of its own.
	callTimeout time.Duration

	mu     sync.Mutex
	tokens map[string]*cachedToken
	// nonces caches the most recent server DPoP-Nonce per target audience for
	// outbound calls, so a steady stream of calls avoids the challenge round-trip.
	nonces map[string]string
}

type cachedToken struct {
	token string
	exp   time.Time
	// notAfter, when set, ends reuse before exp: a delegated token is not
	// served past the expiry of the subject token it was exchanged for.
	notAfter time.Time
}

// servable reports whether the token may still be handed out at now: not
// within early of its own expiry, and not past notAfter.
func (t *cachedToken) servable(now time.Time, early time.Duration) bool {
	if !now.Add(early).Before(t.exp) {
		return false
	}

	return t.notAfter.IsZero() || now.Before(t.notAfter)
}

// Options configures construction of a Client.
type Options struct {
	// Redis is required when the replay backend is redis. If nil and the
	// backend is redis, the client builds one from Configuration.RedisURL.
	Redis redis.UniversalClient
}

// New constructs an auth-client from configuration.
func New(cfg *Configuration, opts ...Options) (*Client, error) {
	var opt Options
	if len(opts) > 0 {
		opt = opts[0]
	}

	jwksURL := cfg.JWKSURL
	if jwksURL == "" {
		jwksURL = strings.TrimSuffix(cfg.IssuerURL, "/") + "/.well-known/jwks.json"
	}

	store, err := newReplayStore(cfg, opt.Redis)
	if err != nil {
		return nil, err
	}

	var ni *nonce.Issuer
	if cfg.DPoPNonceEnabled {
		ni, err = nonce.New(cfg.DPoPNonceTTL)
		if err != nil {
			return nil, err
		}
	}

	dpopKey, err := dpop.GenerateKey()
	if err != nil {
		return nil, err
	}
	jkt, err := dpop.Thumbprint(&dpopKey.PublicKey)
	if err != nil {
		return nil, err
	}

	return &Client{
		cfg:      cfg,
		jwks:     jwks.New(jwksURL, cfg.JWKSCacheTTL),
		replay:   store,
		nonce:    ni,
		dpopKey:  dpopKey,
		jkt:      jkt,
		tokenURL: strings.TrimSuffix(cfg.IssuerURL, "/") + "/token",
		// otel-instrumented transport so outbound S2S calls (service-token mint,
		// DoService background DPoP requests) appear as client spans and
		// propagate trace context to the callee. No-op when tracing is inert.
		httpc:          &http.Client{Timeout: defaultCallTimeout, Transport: otelhttp.NewTransport(http.DefaultTransport), CheckRedirect: answerRedirects},
		httpcNoTimeout: &http.Client{Transport: otelhttp.NewTransport(http.DefaultTransport), CheckRedirect: answerRedirects},
		callTimeout:    defaultCallTimeout,
		tokens:         make(map[string]*cachedToken),
		nonces:         make(map[string]string),
	}, nil
}

// answerRedirects hands a redirect back to the caller instead of following it.
// A followed redirect would carry the token and the proof to another address,
// where the proof, signed for the first address, is refused anyway: the caller
// would get a refusal in place of the redirect, and the token would have
// travelled for nothing.
func answerRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newReplayStore(cfg *Configuration, rc redis.UniversalClient) (replay.Store, error) {
	switch cfg.DPoPReplayBackend {
	case ReplayBackendRedis:
		if rc == nil {
			opts, err := redis.ParseURL(cfg.RedisURL)
			if err != nil {
				return nil, fmt.Errorf("auth-client: invalid redis url: %w", err)
			}

			rc = redis.NewClient(opts)
		}

		return replay.NewRedis(rc), nil
	case ReplayBackendMemory, "":
		return replay.NewMemory(), nil
	default:
		return nil, fmt.Errorf("auth-client: unknown replay backend %q", cfg.DPoPReplayBackend)
	}
}

// authResult is the outcome of validating one request.
type authResult struct {
	user        azugo.User
	needNonce   bool // issue a DPoP-Nonce challenge
	nonceToSend string
}

// validate runs the full inbound validation pipeline for the request, returning
// either an authenticated user, a nonce challenge, or an error.
func (c *Client) validate(ctx *azugo.Context, tokenStr string) (*authResult, error) {
	cl, err := c.parseToken(ctx, tokenStr)
	if err != nil {
		return nil, err
	}

	// A path with a dot part or an undecodable escape is refused for every token,
	// bound or not, before any proof is looked at.
	if err := refuseDotPart(requestPath(ctx)); err != nil {
		return nil, err
	}

	bound := cl.Thumbprint() != ""
	if !bound && c.cfg.RequireDPoP {
		return nil, refuse(errInvalidDPoP, "token is not sender-constrained and this service requires DPoP", nil)
	}

	if bound {
		res, derr := dpop.Verify(ctx.Header.Get("DPoP"), dpop.VerifyOptions{
			Method:      string(ctx.Method()),
			URL:         requestURL(ctx),
			AccessToken: tokenStr,
			MaxAge:      c.cfg.DPoPProofMaxAge,
			Leeway:      c.cfg.TokenClockSkewLeeway,
			// The nonce is not asked of the proof here: a proof without one must be
			// challenged only after its key has been matched to the token's, so a
			// holder of a token without its key is refused and never challenged.
			// The nonce check below covers a missing nonce as well as a stale one.
		})
		if derr != nil {
			return nil, refuse(errInvalidDPoP, "DPoP proof did not verify", derr)
		}

		// Confirm the proof key is the one the token is bound to.
		if res.Thumbprint != cl.Thumbprint() {
			return nil, refuse(errInvalidDPoP, "DPoP proof key is not the key the token is bound to", nil)
		}

		// Validate the server nonce; a missing, bad or stale nonce earns a fresh
		// challenge (an empty nonce never verifies).
		if c.cfg.DPoPNonceEnabled {
			if err := c.nonce.Verify(res.Nonce, c.cfg.TokenClockSkewLeeway); err != nil {
				return c.challenge(), nil
			}
		}

		// Reject replays.
		first, rerr := c.replay.CheckAndSet(ctx, res.JTI, c.cfg.DPoPProofMaxAge+c.cfg.TokenClockSkewLeeway)
		if rerr != nil {
			return nil, fmt.Errorf("auth-client: replay store: %w", rerr)
		}
		if !first {
			// The one refusal a correct client can hit by accident: it reused a
			// proof. Named on its own, because a caller losing background writes
			// to replay is a very different problem from a bad token.
			return nil, refuse(errInvalidDPoP, "DPoP proof jti already seen — replay", nil)
		}
	}

	return &authResult{user: user.New(cl.ToUserClaims())}, nil
}

func (c *Client) challenge() *authResult {
	return &authResult{needNonce: true, nonceToSend: c.nonce.Issue()}
}

// parseToken verifies the access/service token's signature against the cached
// JWKS and checks iss, aud and temporal claims.
func (c *Client) parseToken(ctx context.Context, tokenStr string) (*claims.Claims, error) {
	if tokenStr == "" {
		return nil, refuse(errUnauthorized, "no token on the request", nil)
	}

	// The token must name this service's audience or one of the further ones it
	// accepts; any one suffices, as each principal a token is meant for names
	// itself in its audience [RFC 7519 §4.1.3]. An empty entry is left out: the
	// parser refuses a token whose only audience is "", but would match "" named
	// beside another value.
	audiences := []string{c.cfg.ServiceAudience}
	for _, aud := range c.cfg.AlsoAcceptedAudiences {
		if aud != "" {
			audiences = append(audiences, aud)
		}
	}

	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodES256.Alg()}),
		jwt.WithIssuer(c.cfg.IssuerURL),
		jwt.WithAudience(audiences...),
		jwt.WithLeeway(c.cfg.TokenClockSkewLeeway),
		jwt.WithExpirationRequired(),
	)

	var cl claims.Claims

	_, err := parser.ParseWithClaims(tokenStr, &cl, func(t *jwt.Token) (any, error) {
		// The issuer signs ID tokens with the same key, so the type is what
		// tells an access token from one [RFC 9068 §4].
		if typ, _ := t.Header["typ"].(string); !isAccessTokenType(typ) {
			return nil, fmt.Errorf("the token is typed %q, not as an access token", typ)
		}

		kid, _ := t.Header["kid"].(string)

		return c.jwks.Key(ctx, kid)
	})
	if errors.Is(err, jwks.ErrKeySetUnavailable) {
		// The token was not judged: the fault is upstream, not the caller's.
		return nil, refuse(errKeySetUnavailable, "the key set could not be refreshed", err)
	}
	if err != nil {
		// The JWT error says which check failed — expiry, audience, issuer,
		// signature, an unknown key id — and it was previously discarded, so an
		// expired service token and a forged one read identically in the log.
		return nil, refuse(errUnauthorized, "token rejected", err)
	}

	return &cl, nil
}

// isAccessTokenType reports whether a header's typ names an access token, in
// either of its two forms; a media type is compared without letter case
// [RFC 9068 §4].
func isAccessTokenType(typ string) bool {
	return strings.EqualFold(typ, "at+jwt") || strings.EqualFold(typ, "application/at+jwt")
}

// requestURL reconstructs the absolute request URL for DPoP htu matching,
// starting from the connection's own scheme (whether it is TLS) and the request's host
// (the Host header, or the host of an absolute-form request line, which the
// server takes first; either way the caller's own choice). The first value of X-Forwarded-Proto and X-Forwarded-Host replaces
// them only when the connection's own peer is a proxy the service trusts
// (azugo's REVERSE_PROXY_TRUSTED_IPS), so the htu matches the public URL the
// caller signed its proof for when TLS terminates at the proxy rather than the
// pod. Trust is judged on the peer of the connection, never on an address a
// header names, and the framework's own idea of the client's address (which its
// real-address middleware rewrites from headers) is not used. A trusted proxy
// must set both headers itself, replacing any a client sent. A forwarded scheme
// other than http or https is ignored, and so is a forwarded host that is not a
// plain host or host:port.
// The path is the one that arrived, undecoded: see requestPath.
func requestURL(ctx *azugo.Context) string {
	scheme := "http"
	if ctx.Context().IsTLS() {
		scheme = "https"
	}

	host := string(ctx.Context().Host())

	if peerIsTrustedProxy(ctx) {
		switch p := strings.ToLower(firstForwardedValue(ctx.Header.Get("X-Forwarded-Proto"))); p {
		case "http", "https":
			scheme = p
		}

		if h := firstForwardedValue(ctx.Header.Get("X-Forwarded-Host")); isHostPort(h) {
			host = h
		}
	}

	return scheme + "://" + host + requestPath(ctx)
}

// peerIsTrustedProxy reports whether the address on the other end of the
// connection itself is one the service lists as a trusted proxy. The framework's
// own check reads the client address, which its real-address middleware sets
// from request headers; this one reads the connection, which no request can
// change. No connection, or one that is not TCP, is not trusted.
func peerIsTrustedProxy(ctx *azugo.Context) bool {
	opts := ctx.RouterOptions().Proxy

	if opts.TrustAll {
		return true
	}

	conn := ctx.Context().Conn()
	if conn == nil {
		return false
	}

	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil || addr.IP == nil {
		return false
	}

	for _, ip := range opts.TrustedIPs {
		if ip.Equal(addr.IP) {
			return true
		}
	}

	for _, n := range opts.TrustedNetworks {
		if n.Contains(addr.IP) {
			return true
		}
	}

	return false
}

// isHostPort reports whether h is a host or host:port and nothing more: a
// hostname of letters, digits, hyphens and dots, an IPv4 address, or an IPv6
// address in square brackets, with an optional port of 1 to 65535. Anything
// else (a path, a query, user information, an empty host, a stray colon) is not.
func isHostPort(h string) bool {
	if h == "" {
		return false
	}

	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return false
		}

		lit, rest := h[1:end], h[end+1:]
		if net.ParseIP(lit) == nil || !strings.Contains(lit, ":") {
			return false
		}

		for _, r := range lit {
			if !isIPv6LiteralRune(r) {
				return false
			}
		}

		return rest == "" || (rest[0] == ':' && isPort(rest[1:]))
	}

	host := h

	if strings.Contains(h, ":") {
		var port string

		var err error

		host, port, err = net.SplitHostPort(h)
		if err != nil || !isPort(port) {
			return false
		}
	}

	if host == "" {
		return false
	}

	for _, r := range host {
		if !isHostNameRune(r) {
			return false
		}
	}

	return true
}

// isIPv6LiteralRune reports whether r may stand inside a bracketed IPv6 literal:
// a hex digit, a colon, or a dot (for an embedded IPv4 part).
func isIPv6LiteralRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == ':' || r == '.'
}

// isHostNameRune reports whether r may stand in a host name: a letter, a digit, a
// hyphen or a dot.
func isHostNameRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '.'
}

// isPort reports whether p is a decimal port number from 1 to 65535.
func isPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}

	n := 0

	for _, r := range p {
		if r < '0' || r > '9' {
			return false
		}

		n = n*10 + int(r-'0')
	}

	return n >= 1 && n <= 65535
}

// firstForwardedValue returns the first, trimmed value of a possibly
// comma-separated forwarded header.
func firstForwardedValue(v string) string {
	if v == "" {
		return ""
	}

	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}

	return strings.TrimSpace(v)
}
