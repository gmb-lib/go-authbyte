package authclient

import (
	"net/url"
	"strings"

	"azugo.io/azugo"
)

// What the service logs when it refuses a path for what is in it.
const (
	reasonDotPart         = "the request path holds a dot part"
	reasonMalformedEscape = "the request path holds a malformed escape"
)

// requestPath returns the path of the request as it arrived on the request line,
// before any decoding: the string the router matches its routes on, and the one
// a caller signs in its proof. The framework's own decoded path has its escapes
// resolved, its dot segments removed and its repeated slashes merged, so it can
// differ from what was signed and from what the router sees.
//
// A request line in absolute form carries the path after the host. When it has
// none, or only a query, the server's original path is empty and the address is
// the root, "/".
func requestPath(ctx *azugo.Context) string {
	path := string(ctx.Request().URI().PathOriginal())
	if path == "" {
		return "/"
	}

	return path
}

// refuseDotPart returns the refusal for a path that holds a dot part, or nil. A
// path whose escapes cannot be decoded is refused too, for a reason of its own,
// since it cannot be shown to hold none. The caller gets the answer it gets for a
// proof that does not verify; the reason stays in this service's log.
func refuseDotPart(path string) error {
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return refuse(errInvalidDPoP, reasonMalformedEscape, nil)
	}

	if holdsDotPart(decoded) {
		return refuse(errInvalidDPoP, reasonDotPart, nil)
	}

	return nil
}

// holdsDotPart reports whether a path, already decoded once from the form it
// arrived in (so %2F has become a slash), holds a dot part: split on "/", a piece
// that is exactly "." or ".." is one. The router matches the path as it arrived
// and would hand such a piece to a route as a value, where a service may use it
// as a path of its own; and a proof compared with the path as it arrived would
// match it. So the check refuses it, and does not leave that to a mismatch.
// A path whose escapes cannot be decoded is refused before this is asked: it
// cannot be told to hold no dot part, and no token has a use for it.
func holdsDotPart(decoded string) bool {
	for _, piece := range strings.Split(decoded, "/") {
		if piece == "." || piece == ".." {
			return true
		}
	}

	return false
}
