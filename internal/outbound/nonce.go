package outbound

import (
	"encoding/json"
	"net/http"
)

// AsksForNonce reports whether an authorization server's answer asks for the
// request to be repeated with the server nonce it carries. A token endpoint
// says so with a 400 and the error code use_dpop_nonce [RFC 9449 §8]; a 401
// carrying a nonce is taken the same way, as a resource server says it [§9].
// Without a nonce there is nothing to repeat the request with.
func AsksForNonce(status int, nonce string, body []byte) bool {
	if nonce == "" {
		return false
	}

	switch status {
	case http.StatusUnauthorized:
		return true
	case http.StatusBadRequest:
		var answer struct {
			Error string `json:"error"`
		}

		return json.Unmarshal(body, &answer) == nil && answer.Error == "use_dpop_nonce"
	default:
		return false
	}
}
