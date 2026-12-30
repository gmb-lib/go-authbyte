// Package claims defines the JWT claim model shared by the Identity/Auth
// service (which issues tokens) and the auth-client library (which validates
// them). Keeping the model in one place guarantees the issuer and every
// consumer agree on the wire format.
package claims

import (
	"strings"

	"azugo.io/azugo/token"
	"github.com/golang-jwt/jwt/v5"
)

// Standard claim names used across the platform.
const (
	ClaimScope        = "scope"
	ClaimLoA          = "loa"
	ClaimLoginMethod  = "login_method"
	ClaimName         = "name"
	ClaimGivenName    = "given_name"
	ClaimFamilyName   = "family_name"
	ClaimSerialNumber = "serial_number"
	ClaimConfirm      = "cnf"
	ClaimClientID     = "client_id"
	ClaimAct          = "act"
	ClaimTenant       = "tenant"
)

// ServiceSubjectPrefix marks a subject as a service (machine) identity rather
// than a human user. e.g. "svc:signflow".
const ServiceSubjectPrefix = "svc:"

// Confirmation is the RFC 7800 `cnf` claim. For DPoP-bound tokens it carries
// the JWK SHA-256 thumbprint (`jkt`) of the key the token is sender-constrained
// to.
type Confirmation struct {
	JKT string `json:"jkt,omitempty"`
}

// Actor is the RFC 8693 `act` claim — the party currently acting on behalf of
// the token's subject. When one delegated token is exchanged for another, the
// new actor nests the previous one in `act`, recording the full delegation
// chain (e.g. the orchestrator acting for the user, on behalf of the BFF).
type Actor struct {
	// Subject identifies the acting party (a service client id).
	Subject string `json:"sub,omitempty"`
	// Act is the prior actor in the delegation chain, if any.
	Act *Actor `json:"act,omitempty"`
}

// Chain lists the parties acting on behalf of the token's subject: the one
// presenting the token first, then each one before it, in the order the `act`
// claims nest. An actor that names nobody ends the list.
func (a *Actor) Chain() []string {
	var out []string
	for cur := a; cur != nil && cur.Subject != ""; cur = cur.Act {
		out = append(out, cur.Subject)
	}

	return out
}

// ClaimReader reads one claim of a request's user by its name. azugo's User
// satisfies it.
type ClaimReader interface {
	ClaimValue(name ...string) string
}

// ActingClient names the client that presented the token a request's user was
// built from (ToUserClaims): on a token minted on behalf of its subject, the
// service acting for them, the first of the `act` chain; on a service's own
// token, that service. A token without an `act` chain answers its `client_id`,
// the client it was issued to: on a person's own token that is the app they signed
// in with, not nobody. A token with neither answers "". A route that must
// answer only certain clients, whoever they act for, checks this; the subject
// says whom the request is for, this says who brought it.
func ActingClient(u ClaimReader) string {
	if u == nil {
		return ""
	}
	if a := strings.TrimSpace(u.ClaimValue(ClaimAct)); a != "" {
		return a
	}

	return strings.TrimSpace(u.ClaimValue(ClaimClientID))
}

// Claims is the union of every claim the platform issues. A single struct
// covers both user and service tokens; fields that do not apply to a given
// token type are simply omitted (`omitempty`). It embeds golang-jwt's
// RegisteredClaims so the standard temporal/identity validations apply.
type Claims struct {
	jwt.RegisteredClaims

	// Scope is space-delimited per OAuth2 convention (e.g.
	// "envelopes:write documents:read").
	Scope string `json:"scope,omitempty"`
	// LoA is the assurance level for user tokens (e.g. "substantial", "high").
	LoA string `json:"loa,omitempty"`
	// LoginMethod drives the signing-identity binding for user tokens.
	LoginMethod string `json:"login_method,omitempty"`

	// Display fields (user tokens only).
	Name       string `json:"name,omitempty"`
	GivenName  string `json:"given_name,omitempty"`
	FamilyName string `json:"family_name,omitempty"`

	// SerialNumber is the eIDAS personal/legal identity code of the user (e.g.
	// "PNOLV-XXXXXX-XXXXX"), present on user tokens. It identifies the named party
	// for non-repudiation — e.g. matching an invited co-signer slot to the caller.
	// Carried through on-behalf delegation so a downstream service still sees the
	// signing user's identity code.
	SerialNumber string `json:"serial_number,omitempty"`

	// Tenant is the organisation the user acts under, resolved from the
	// membership register at token issue (deployments without a register mint
	// no tenant). Multi-tenant resource services scope every operation by it —
	// "tenant from the token", never from request data. Carried through
	// on-behalf delegation like the identity code.
	Tenant string `json:"tenant,omitempty"`

	// ClientID is the requesting service client id (service tokens).
	ClientID string `json:"client_id,omitempty"`

	// Confirmation holds the DPoP key thumbprint binding.
	Confirmation *Confirmation `json:"cnf,omitempty"`

	// Act records on-behalf-of delegation: the service acting for Subject, with
	// any prior actor nested (RFC 8693 token exchange). Present only on
	// delegated tokens; the token still authorizes as Subject (the end user).
	Act *Actor `json:"act,omitempty"`
}

// Delegated reports whether the token was minted via on-behalf-of delegation
// (it carries an `act` actor) rather than issued directly to its subject.
func (c *Claims) Delegated() bool {
	return c.Act != nil
}

// IsService reports whether the token represents a service identity.
func (c *Claims) IsService() bool {
	return strings.HasPrefix(c.Subject, ServiceSubjectPrefix)
}

// Thumbprint returns the bound DPoP key thumbprint, or "" if the token is not
// DPoP-bound.
func (c *Claims) Thumbprint() string {
	if c.Confirmation == nil {
		return ""
	}

	return c.Confirmation.JKT
}

// Scopes splits the space-delimited scope string into individual scope tokens.
func (c *Claims) Scopes() []string {
	return strings.Fields(c.Scope)
}

// ToUserClaims converts the validated claims into the claim map consumed by
// azugo's user.New. Scopes are pre-split into a slice so azugo treats each
// "group:level" entry as a distinct scope (its default item separator is a
// comma, which would not split our space-delimited form).
func (c *Claims) ToUserClaims() map[string]token.ClaimStrings {
	m := map[string]token.ClaimStrings{
		"sub": {c.Subject},
	}

	if scopes := c.Scopes(); len(scopes) > 0 {
		m[ClaimScope] = scopes
	}
	if c.LoA != "" {
		m[ClaimLoA] = token.ClaimStrings{c.LoA}
	}
	if c.LoginMethod != "" {
		m[ClaimLoginMethod] = token.ClaimStrings{c.LoginMethod}
	}
	if c.Name != "" {
		m[ClaimName] = token.ClaimStrings{c.Name}
	}
	if c.GivenName != "" {
		m[ClaimGivenName] = token.ClaimStrings{c.GivenName}
	}
	if c.FamilyName != "" {
		m[ClaimFamilyName] = token.ClaimStrings{c.FamilyName}
	}
	if c.SerialNumber != "" {
		m[ClaimSerialNumber] = token.ClaimStrings{c.SerialNumber}
	}
	if c.Tenant != "" {
		m[ClaimTenant] = token.ClaimStrings{c.Tenant}
	}
	if c.ClientID != "" {
		m[ClaimClientID] = token.ClaimStrings{c.ClientID}
	}
	// The delegation chain, the one presenting the token first, so a route can
	// tell who brought a request as well as whom it is for (ActingClient).
	if chain := c.Act.Chain(); len(chain) > 0 {
		m[ClaimAct] = token.ClaimStrings(chain)
	}

	return m
}
