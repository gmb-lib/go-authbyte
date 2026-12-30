// Package jwks provides a caching client for an Identity/Auth JWKS endpoint.
// Public signing keys are cached per pod and refreshed on a TTL; a request for
// an unknown `kid` triggers an out-of-band refresh (fail-closed if it stays
// unknown, and rate-limited so unknown kids cannot be used to generate traffic
// at the issuer). Validation never blocks on a network call once the cache is
// warm.
//
// The unknown-kid refresh is what lets a signing-key rotation take effect
// without restarting every consumer: the issuer publishes the new key, the first
// token carrying it misses the cache, and the fetch that follows picks it up.
package jwks

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/gmb-lib/go-authbyte/internal/outbound"

	jose "github.com/go-jose/go-jose/v4"
)

// ErrUnknownKey is returned when no key matches the requested kid even after a
// refresh.
var ErrUnknownKey = errors.New("jwks: no key for kid")

// ErrKeySetUnavailable is returned when a key is not in the cache and the key
// set could not be refreshed: the fetch failed, or the last one did and the next
// is still waiting. Whether the issuer publishes the key is then not known, so
// it is not ErrUnknownKey.
var ErrKeySetUnavailable = errors.New("jwks: the key set could not be refreshed")

// DefaultMinRefreshInterval bounds how often an unknown kid may cause a fetch.
// Without it, tokens carrying made-up kids would let any caller drive traffic at
// the issuer; with it, an unrecognised kid costs at most one fetch per interval
// and a genuine key rotation is picked up within that long.
const DefaultMinRefreshInterval = 30 * time.Second

// defaultFetchTimeout bounds one fetch of the key set.
const defaultFetchTimeout = 10 * time.Second

// fetching is one fetch of the key set, shared by everyone who waits for it. err
// is set before done is closed.
type fetching struct {
	done chan struct{}
	err  error
}

// Client fetches and caches a JWKS document.
type Client struct {
	url         string
	ttl         time.Duration
	minInterval time.Duration
	http        *http.Client
	// fetchTimeout is the ceiling over one fetch, whatever the HTTP client's own.
	fetchTimeout time.Duration
	now          func() time.Time

	mu          sync.RWMutex
	keys        map[string]crypto.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	lastErr     error     // why the last attempt failed; nil after one that did not
	inflight    *fetching // the fetch running now, or nil
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient overrides the HTTP client used to fetch the JWKS. A fetch ends
// after 10 seconds whatever the client's own timeout, which may end it sooner.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) { c.http = h }
}

// WithMinRefreshInterval overrides how often an unknown kid may trigger a fetch.
// Lower values shorten the window during which a rotated key is rejected; higher
// values give the issuer more protection from unknown-kid traffic.
func WithMinRefreshInterval(d time.Duration) Option {
	return func(c *Client) { c.minInterval = d }
}

// New returns a JWKS client for the given endpoint and cache TTL.
func New(jwksURL string, ttl time.Duration, opts ...Option) *Client {
	c := &Client{
		url:          jwksURL,
		ttl:          ttl,
		minInterval:  DefaultMinRefreshInterval,
		http:         &http.Client{Timeout: defaultFetchTimeout},
		now:          time.Now,
		fetchTimeout: defaultFetchTimeout,
		keys:         make(map[string]crypto.PublicKey),
	}

	for _, o := range opts {
		o(c)
	}

	return c
}

// Key returns the public key for kid, refreshing the cache if the kid is
// unknown or the cache has expired.
func (c *Client) Key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	if k, ok := c.cached(kid); ok {
		return k, nil
	}

	// Record which version of the cache we based that miss on, so refresh can
	// tell "nobody has fetched since I looked" from "another goroutine already
	// fetched while I waited for the lock". Deciding that on the cache's AGE
	// instead is what made an unknown kid unrecoverable: a cache still inside its
	// TTL looked fresh, so the refresh short-circuited and the key that had just
	// been rotated in was never fetched.
	c.mu.RLock()
	seenAt := c.fetchedAt
	c.mu.RUnlock()

	if err := c.refresh(ctx, seenAt); err != nil {
		return nil, err
	}

	if k, ok := c.cached(kid); ok {
		return k, nil
	}

	return nil, fmt.Errorf("%w: %s", ErrUnknownKey, kid)
}

func (c *Client) cached(kid string) (crypto.PublicKey, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.now().Sub(c.fetchedAt) > c.ttl {
		return nil, false
	}

	k, ok := c.keys[kid]

	return k, ok
}

// refresh brings the cache up to date, or waits for the fetch that is doing it.
//
// seenAt is the cache stamp the caller observed before asking. If the stamp has
// moved by the time we hold the lock, another caller's fetch brought what we
// were about to fetch and we take its result — that, not the cache's age, is the
// correct de-duplication test. Beyond that, fetches are rate-limited by
// minInterval so a stream of unknown kids cannot be turned into a stream of
// requests to the issuer.
//
// The fetch runs on its own, under its own time limit: a caller that goes away
// stops waiting for it, and takes it from nobody else.
func (c *Client) refresh(ctx context.Context, seenAt time.Time) error {
	f, err := c.join(ctx, seenAt)
	if f == nil {
		return err
	}

	// Watching a request's context takes this; see package outbound.
	wait, stop := outbound.Context(ctx)
	defer stop()

	// A caller that is already gone does not wait, however fast the answer.
	if wait.Err() == nil {
		select {
		case <-f.done:
			if f.err != nil {
				return fmt.Errorf("%w: %w", ErrKeySetUnavailable, f.err)
			}

			return nil
		case <-wait.Done():
		}
	}

	return fmt.Errorf("%w: %w", ErrKeySetUnavailable, wait.Err())
}

// join answers the fetch to wait for, starting one when none is running. With
// no fetch to wait for it answers nil, and the error to give the caller.
func (c *Client) join(ctx context.Context, seenAt time.Time) (*fetching, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Another caller's fetch finished while we waited for the lock.
	if !c.fetchedAt.Equal(seenAt) {
		return nil, nil
	}

	if c.inflight != nil {
		return c.inflight, nil
	}

	// Rate limit on ATTEMPTS, not successes: a failing issuer must not be
	// hammered either. After a fetch that worked, returning nil leaves the caller
	// to report the kid as unknown from the cache it already has; after one that
	// failed, the cache cannot say so.
	now := c.now()
	if !c.lastAttempt.IsZero() && now.Sub(c.lastAttempt) < c.minInterval {
		if c.lastErr != nil {
			// Not wrapped: that failure was an earlier fetch's, not this call's.
			return nil, fmt.Errorf("%w: the next fetch waits, the last one failed: %s", ErrKeySetUnavailable, c.lastErr.Error())
		}

		return nil, nil
	}

	// The context is detached here, while the caller's request is being served,
	// and before anything says a fetch is under way: a panic here must not leave
	// one that nobody ends.
	detached := outbound.Detached(ctx)

	c.lastAttempt = now
	c.inflight = &fetching{done: make(chan struct{})}

	go c.run(detached, c.inflight)

	return c.inflight, nil
}

// run fetches the key set for everyone waiting on f.
func (c *Client) run(ctx context.Context, f *fetching) {
	ctx, cancel := context.WithTimeout(ctx, c.fetchTimeout)
	defer cancel()

	var (
		keys map[string]crypto.PublicKey
		err  error
	)

	defer func() {
		// Nothing above this goroutine would recover a panic of the transport.
		if p := recover(); p != nil {
			err = fmt.Errorf("jwks: fetch failed: %v", p)
		}

		c.mu.Lock()
		if err == nil {
			c.keys = keys
			c.fetchedAt = c.now()
		}
		c.lastErr, f.err = err, err
		c.inflight = nil
		c.mu.Unlock()

		close(f.done)
	}()

	keys, err = c.fetch(ctx)
}

// fetch asks the issuer for the key set.
func (c *Client) fetch(ctx context.Context) (map[string]crypto.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks: fetch failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("jwks: parse failed: %w", err)
	}

	keys := make(map[string]crypto.PublicKey, len(set.Keys))
	for i := range set.Keys {
		k := set.Keys[i]
		keys[k.KeyID] = k.Key
	}

	return keys, nil
}
