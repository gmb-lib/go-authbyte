# Changelog

Notable changes to this library, newest first. Versions are git tags; this file is written
for whoever bumps the dependency — what changed, and what it means for code that already
uses it.

## v0.58.0

**`GetJSON`, `PostJSON` and their on-behalf forms now end after 15 seconds, a nonce challenge is no longer logged
as a refused request, and one caller going away no longer costs the others the signing keys.** No signature
changes. **Check one thing:** a call through those four that legitimately takes longer than 15 seconds now fails;
make it with `DoServiceWithTimeout` or `DoServiceOnBehalfWithTimeout`.

### Changed

- **`GetJSON`, `PostJSON`, `GetJSONOnBehalf`, `PostJSONOnBehalf` have a time limit.** Before, a service that took
  the call and never answered held it without end. The limit is 15 seconds over the whole call: the token, the
  request and the one repeated after a nonce challenge, and reading the answer. A deadline of your context that is
  sooner still wins. A call that runs out of time returns an error matching `context.DeadlineExceeded`.
- **Through those four calls, a host that does not answer the connection attempt is now waited for longer:** a
  host that is down, or one whose packets are dropped, holds the caller for the whole 15 seconds, or until your
  context's earlier deadline, where before the call gave up after about 3 seconds. A refused connection still
  fails at once. A client that was given its own dialer dials as that dialer does.
- **A token request is repeated after a nonce challenge given as a `400`** with the error `use_dpop_nonce`, as
  well as after a `401`, in `authclient` and `asclient` [RFC 9449 §8]. Take this version before an authorization
  server starts answering that way.
- **`jwks.Client.Key` shares one fetch among its callers**, with a limit of 10 seconds of its own, also when
  `WithHTTPClient` gave a client without one. A caller that is cancelled or out of time returns at once, with an
  error matching `jwks.ErrKeySetUnavailable` and its context's error, and the fetch goes on. A key that is already
  cached is answered while a fetch runs.

### Fixed

- The inbound gate puts `DPoP-Nonce` and `WWW-Authenticate` on a nonce challenge before the error is rendered, so
  a renderer can tell it from a refusal. With go-platform-kit `v1.17.0` or later the challenge is then logged at
  debug instead of as the warning `request error`; with an earlier one nothing changes in the log. The two headers
  are set again after rendering, so an error handler that builds the answer anew does not lose them.
- A `2xx` answer to `GetJSON`, `PostJSON` or their on-behalf forms whose body cannot be decoded (a
  `Content-Encoding` that is not supported, or a broken compressed body) is now an error. Before, the call
  succeeded and filled nothing in. An empty body is accepted as before.
- `asclient` reads at most 8 MiB of an answer and returns an error for a longer one. Before, it read any length.
- A key fetch that one caller cancelled no longer makes other callers answer "the key set could not be refreshed"
  for the next 30 seconds.
- Documentation: `claims.ActingClient` on a token without an `act` chain answers the client the token was issued
  to, so for a person's own token the app they signed in with, not an empty string. The behaviour is unchanged.
  Check a list of allowed clients against it.

## v0.57.0

**A service can name itself in the reader's language.** Additive: a service that sets no labels sends the same
document as before.

### Added

- **`permissions.Set.SetLabels`**: the service's name per language tag, such as `{"lv": "Atskaites"}`, with the same
  shape checks as a permission's `Labels`. The service's entry in the declaration and in the configuration section gets
  `labels`, left out when there are none; `displayName` stands for a language with no label.
- **Before you set labels: update the membership register's database first.** A register whose database is older than
  the one that knows this member refuses the whole declaration of a service that sends it, its permissions and levels
  included, not only the labels. The same holds for a configuration section applied by hand.

## v0.56.0

**A call made with a token the caller holds can take its own time limit.** Additive: nothing that exists changes.

### Added

- **`authclient.DoWithTokenWithTimeout`**: `DoWithToken` with an overall timeout for the one call in place of the
  client's 15 seconds, as `DoServiceWithTimeout` is for `DoService`. The timeout covers the whole call, the request
  repeated after a nonce challenge included; an earlier deadline of the context still holds, and a timeout of zero or
  less is refused before anything is sent. **Who needs it:** a service that passes `DoWithToken` a context with a
  longer deadline and expects it to hold. It never did: the client's own ceiling ended the call after 15 seconds.

## v0.55.0

**The inbound check takes only tokens typed as access tokens, and a key set that cannot be fetched is no longer
answered as a bad token.** For a service whose tokens come from an authorization server that types them `at+jwt`, no
code has to change.

### Fixed

- **`Authenticate` and `TryAuthenticate` accepted a token of any type**, an ID token among them if its audience
  matched. They now require the header's `typ` to be `at+jwt` or `application/at+jwt`, without regard to letter case
  [RFC 9068 §4]; anything else, `JWT` and no `typ` included, gets the same `401` as a bad signature, and the service
  logs the reason. **What to check:** that your authorization server types its access tokens so, and that tests or
  stand-in issuers which mint their own tokens for this gate set the header.
- **A failed fetch of the signing keys read as an unknown key id**, at the gate as a `401` and, while the next fetch
  waited, from `jwks.Client.Key` as `ErrUnknownKey`. `Key` now answers the new `jwks.ErrKeySetUnavailable` in both
  cases, and the gate answers `503`. The request is refused as before. **What a caller sees:** `errors.Is(err,
  jwks.ErrUnknownKey)` no longer matches while the set cannot be refreshed; a service that treats an outage apart
  matches `jwks.ErrKeySetUnavailable`. During an outage a token naming a key that is not cached gets `503`, a made-up
  key id too, since which keys are published is not known then.

## v0.54.0

**Calls made with a request's own context no longer keep reading it after the request ended.** `net/http` can go on
reading a call's context once the call has answered, and a request context is reused for a later request, so such a
reader could see that later request's values. No caller has to change anything, and a caller that already passes a
detached context sees no difference.

### Fixed

- **Token, key-exchange, `DoService`, `DoWithToken`, streamed, `asclient` and JWKS calls** hand `net/http` a context
  that is safe to read late, whether they were given the request context or one wrapped around it. A wrapper's
  deadline, cancellation, trace span, baggage, correlation id and app instance id are kept; other values added by a
  wrapper are not handed to the HTTP transport. The context of a request served through `fasthttpadaptor` is covered
  too. All of this holds for a call started while its request is still being served. A context a caller wraps around
  `ctx.Context()` itself is not covered; wrap the `*azugo.Context` instead.
- **The README and `ExchangeKey`** now say that exchanging an API key needs an authorization server that accepts that
  subject token type, which `authbyte-core` does not at present.

## v0.53.0

**`placement` copies the tenant's assistants and the roles each holds, and the library takes Azugo v0.53.2.** The new
field is additive: a `Store` that ignores it behaves as before. A service that must know an assistant's roles keeps them
in `Replace`, and answers an empty `Version` while it holds a copy without them.

### Added

- **`placement.Assistant`** (`Key`, `RoleIDs`) and **`Definitions.Assistants`**. An assistant is a named machine member
  of the tenant through which one person works from an AI app, keyed `svc:assistant-<ULID>`; `RoleIDs` are the tenant's
  roles it holds now, across the tenant, and are never nil. A role id that is not among the roles carries nothing.
- **Nil and empty differ.** Nil `Assistants` means the register does not say (it predates them); an empty list means the
  tenant has none. A service that must know an assistant's roles refuses while it does not know.
- **An assistant with no key** refuses the whole answer, as a role with no id does, and the copy stays as it was.
- **The version after a bump.** A store that needs the assistants and holds a copy from before them answers an empty
  version, so the whole answer is read again rather than answered as unchanged.

### Changed

- **Azugo v0.53.2 and Azugo Core v0.52.3**, with fasthttp v1.84.0. A service that takes this version inherits them:
  Azugo fixes a race between reading a request's context and its release, adds `Context.Unpooled` for code that keeps a
  context past the request, and `SetContext` now panics on a context derived from the one it is installed in (or from
  its `Unpooled`). Its proxy now streams an upstream response it does not rewrite.

## v0.52.0

**Brings Azugo v0.53** (through go-platform-kit v1.16.0). No source change in the library's own code;
two receives in one test now check their result (the newer linter asks it).

### Changed

- **go-platform-kit v1.16.0, Azugo v0.53.0 and Azugo Core v0.52.2**, with the remaining dependency graph refreshed. A
  service that takes this version inherits them. Read go-platform-kit v1.16.0's entry for what Azugo v0.53
  changes for a service (a proxy listed by address stays trusted, `ctx.JSON` writes into a pooled buffer that must not
  be kept past the response, `ctx.Accepts` honours `q` weights).

## v0.51.0

**Brings Azugo v0.52** (through go-platform-kit v1.15.0) **and OpenTelemetry's otelhttp v0.73.0.** No source change in
the library's own code; one test adjusted to otelhttp's new API.

### Changed

- **go-platform-kit v1.15.0, Azugo v0.52.1, Azugo Core v0.52.1 and fasthttp v1.83.0**, with `golang-jwt/jwt/v5`
  v5.4.0, `go-redis/v9` v9.24.1 and `golang.org/x/crypto` v0.62.0. A service that takes this version inherits Azugo
  v0.52: read go-platform-kit v1.15.0's entry for what it changes (cookies secure by default and
  `CookieDefaultSecurity()` removed, the request context after the request ends, forwarded headers read from the right).
- **otelhttp v0.73.0** traces the outbound clients this library builds (`asclient`, `authclient`): a client span is now
  named by the HTTP method alone (`GET`, where it was `HTTP GET`), and the request and response body-size metrics and
  the `url.scheme` metric attribute are opt-in (`OTEL_GO_X_HTTP_METRICS_OPTIN`, `OTEL_GO_X_HTTP_METRIC_ATTRIBUTES_OPTIN`).
  A filter or dashboard that names `HTTP GET` needs the new name.
- **fasthttp v1.83.0 refuses a request line that carries a fragment** (`GET /path?a=b#frag`) with `400` before any
  handler runs, as RFC 9112 §3.2 allows no fragment in a request target; the auth gate is never asked about one. Its
  test now pins that refusal.
- **Each tree is tested once.** The pipeline's tests run on the push that brings a tree; a pull request, the merge to
  main and a release of the same files (Markdown files aside) find that run's proof and skip them. A change of any
  other file, a hotfix on main included, is a new tree and is tested.

## v0.50.1 (not released; folded into v0.51.0)

Nothing in the library changes; only how its tests are run.

### Changed

- **Each tree is tested once.** The pipeline's tests run on the push that brings a tree; a pull request, the merge to
  main and a release of the same files (Markdown files aside) find that run's proof and skip them. A change of any
  other file, a hotfix on main included, is a new tree and is tested.

## v0.50.0

The assistant rule moves into the `claims` package, and the proof check no longer takes the address it compares with from any sender. Read "Before you use it" before you bump: a service behind a TLS-ending proxy must list that proxy as trusted.

### Added

- **`claims.AssistantOf(subject, chain)`** answers the assistant a pass was made through: an assistant is a member acting for one person, read only from the token's `act` chain (`Actor.Chain()`), never from anything a caller sends. No assistant in the chain answers `""` and no error; exactly one of the shape `svc:assistant-` followed by a 26-character upper-case ULID, on a person's subject, answers that key. Otherwise it returns one of three errors: **`ErrAssistantTwice`** (more than one assistant in the chain), **`ErrAssistantShape`** (an assistant key of another shape) and **`ErrAssistantForNonPerson`** (an assistant on a subject that is empty or a service's). Their texts are the sentences a service sends to the caller when it refuses the pass, and they do not change.
- **`claims.IsPersonSubject(subject)`** reports whether a subject is not empty (after trimming) and not a service's, and the constant **`claims.AssistantSubjectPrefix`** (`svc:assistant-`).

### Fixed

- **The proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only when the connection's own peer is a trusted proxy.** Before, any sender's values were used, so the address a proof was compared with could name another scheme or host. Now the scheme is the connection's (TLS or not) and the host is the request's own (its `Host` header, or the host of an absolute-form request line, which the server takes first), and the first value of each forwarded header replaces them only when the peer of the connection is a proxy the service lists (azugo's `REVERSE_PROXY_TRUSTED_IPS`). Trust is judged on that peer, not on the client address the framework's real-address middleware sets from headers, so a header cannot switch it on and a proxy listed by its address is recognised behind that middleware. A forwarded scheme other than `http` or `https`, and a forwarded host that is not a plain `host` or `host:port`, are ignored. A host the router was configured with (azugo's `RouterOptions.Host`) is no longer used for the compared address, where the old code's `ctx.Host()` returned it first; no fleet service sets it, but a service that does must know.

### Changed

- **Go 1.27.5**, for four advisories in the standard library that the library's own calls reach (GO-2026-7038, GO-2026-7049, GO-2026-7051, GO-2026-7052). A service that takes this version builds with Go 1.27.5 or later.

### Before you use it

- A service behind a TLS-ending proxy that checks proofs must list that proxy's address or network in `REVERSE_PROXY_TRUSTED_IPS`, or every bound call is refused with `invalid_dpop_proof`: the proof is signed for the public address and the service now compares it with the address the proxy connected to.
- An unset `REVERSE_PROXY_TRUSTED_IPS` trusts `127.0.0.1` (azugo's default), so a peer on the loopback address, such as a sidecar, is a trusted proxy unless the variable says otherwise.
- The proxy must set `X-Forwarded-Proto` and `X-Forwarded-Host` itself, replacing any value a client sent, never append to or pass them through: a listed proxy's values are taken as true.
- `REVERSE_PROXY_TRUSTED_IPS="*"` trusts every sender, so a service that sets it keeps the old behaviour (any caller's forwarded values are used). List the proxy's address or network instead.
- The `Host` header is still the caller's: the check ties a proof to the address the request reached, not to a host the caller cannot choose.
- A service that copied the assistant rule can call `claims.AssistantOf` and keep its refusal texts: pass the errors' text (`err.Error()`) as the refusal's sentence.

## v0.49.0

A streamed form of the service calls for file bytes, and the buffered calls no longer hand over a shortened answer. Read "Before you use it" before you bump: an answer that used to come back cut now comes back as an error.

### Added

- **`DoServiceStream`, `DoServiceForTenantStream` and `DoServiceOnBehalfStream`** answer a `*StreamResponse` whose `Body` is the answer's body, unread, for the caller to copy onward and close. Each takes its token exactly as its buffered twin does, and the DPoP proof, the correlation id and the one retry on a resource nonce challenge are the same. The library reads none of the body and limits none of it, so a file of any length arrives whole. An answer of any status is returned this way, a refusal included.
- **A streamed call runs with no client-level timeout** (the 15-second one would cut a long body), so the context's deadline is its only limit: **a context without a deadline is refused** with `ErrNoDeadline` (found with `errors.Is`) before a token is asked for. Cancelling the context ends a body read that is under way with an error. The `...WithTimeout` forms have no streamed twin; the context's deadline does what they do.
- **`ReadAtMost(res, max)`** reads a streamed answer's body when it holds at most `max` bytes and closes it: for a refusal's small JSON, never for file bytes. A negative `max` is an error.
- **`StreamResponse.BodyWithCancel(cancel)`** answers the body as a reader whose `Close` also cancels the call's context: for a writer that reads the body after the handler has returned (fasthttp's `SetBodyStream`), so the context lives as long as the copy.
- **`ResponseTooLargeError`** (`Method`, `URL`, `Limit`, no part of the body), found with `errors.As`, and the constant **`BufferedBodyLimit`** (16 MiB).

### Changed

- **An answer longer than 16 MiB is now an error on the buffered calls** (`DoService`, `DoServiceForTenant`, `DoServiceOnBehalf`, their `...WithTimeout` forms and `DoWithToken`). Before, the body was cut at 16 MiB and returned with its status as if it were whole; now the call returns `*ResponseTooLargeError` and no response. The limit is unchanged and not configurable: file bytes belong on the streamed calls.
- **A body that cannot be read to the end its answer declares is now an error** on the same calls: a connection lost in the middle of the body, or a deadline that passes while it is read. Before, the bytes that had arrived were returned with the status as a whole answer. The error wraps the cause (`io.ErrUnexpectedEOF` for a connection closed early). An answer that declares no length ends where the connection ends, so a cut there still cannot be seen; Go and fasthttp services always declare one.
- The body of a nonce challenge, which is thrown away before the request is repeated, is read to at most 1 MiB.
- **No call follows a redirect any more** (the service calls, the streamed calls and the token request): a `3xx` is returned as the answer. Before, the client followed it and sent the token and the proof to the new address, where the proof, signed for the first address, was refused: the caller got a `401` in place of the redirect, and the token had travelled for nothing.

### Before you use it

- A caller that reads files or other bodies that can exceed 16 MiB through a buffered call moves that read to a streamed call, closes the body, and checks the length and digest it expects while it copies: a status cannot be changed after the first byte has been sent onward.
- A test that pinned the old cut (a 16 MiB answer with a `200`, or a short body after a dropped connection) now gets an error.
- A context passed to a streamed call needs a deadline: `context.WithTimeout` around the request's own context, sized for the largest file. The context and the body must live until the copy ends; when the body is handed to a writer that reads it after the handler returns, hand it `BodyWithCancel(cancel)`.
- A caller that relied on a redirect being followed gets the `3xx` now. A callee that checks the proof already refused such a call at the new address; a redirect to an address that needs no token (a pre-signed store address, say) used to be followed and is now returned to the caller.

## v0.48.0

A fix to the inbound middleware that changes what the proof check compares, and a change to what the outbound helpers sign. No exported symbol changes, but read "Before you use it" before you bump.

### Fixed

- **A path holding an encoded slash, a percent sign, a bracket or a comma is no longer refused.** The inbound check compared the proof's `htu` with an address built from the framework's decoded path, while the router matches the path as it arrived, so a request whose path part held `%2F`, `%25`, `%28`/`%29`, `;`, `,`, `?`, `#`, `!`, `'`, `*`, `[` or `]` written as an escape was refused with a `401` although the proof was right. The check now compares the path as it arrived, never decoded and never written again; the only normalisation is that the hex digits of an escape are compared without regard to case (`%2f` is `%2F`). An escape is still not the character it stands for (`%41` is not `A`), and a percent sign not followed by two hex digits is refused. A service gets this by taking the version.
- **A path with a dot part is refused on purpose.** A path in which a piece, after its escapes are decoded once, is exactly `.` or `..` (`/x/..`, `/x/%2e%2e`, `/x/a%2F..%2Fy`) is refused with a `401` and `WWW-Authenticate: DPoP error="invalid_dpop_proof"` before its proof is looked at, for every token, bound or not. Before, a dot part was refused for a caller who signed the path as sent and accepted for one who signed the resolved path (the example under "Before you use it"), and the router handed `..` to a route as a value; now it is refused for both. A path with an escape that cannot be decoded (`%zz`, a lone `%`) is refused the same way, for every token.
- **The outbound helpers sign what they send.** `GetJSON`, `PostJSON`, `GetJSONOnBehalf` and `PostJSONOnBehalf` sent through the framework's HTTP client, which writes the path decoded and escaped again in its own way (a parenthesis or bracket as an escape, an encoded slash as a slash), while the proof was signed for the path as the caller wrote it. They now sign the path as the client writes it, so a service on this version accepts their calls. A call whose path the HTTP client would change in structure (an encoded slash, a dot segment, repeated slashes, an escape that cannot be decoded), or in which it would write an escape as the plain character (`%2D` for `-`, `%41` for `A`, `%2C` for `,`, `%3B` for `;` and the like, which the service would route differently), or whose address has no scheme and host, is refused by the library with an error and is not sent, before a token is asked for: the client would send it to a route the caller did not address.

### Before you use it

- A caller of `dpop.Verify` that builds `VerifyOptions.URL` from a decoded path must pass the path as it arrived on the request line, never decoded. The same holds for a service that builds the address itself: use the path before any decoding.
- A proof signed for the decoded form of a path is now refused. Examples: signed `/a/b` and sent `/a%2Fb`; signed `/a` and sent `/a%3Fx`; signed `/x/` and sent `/x/y/..`. A caller that signs the address it sends is not affected; one that signed a tidied form of it is.
- A path with a dot part or an undecodable escape is refused for a token that is not bound to a key too, where it was let through before.

## v0.47.2

The same code as v0.47.1, tagged a second time while the public module proxy could not fetch new versions. Moving
between the two changes nothing.

## v0.47.1

A fix to the inbound middleware and one new setting. The only addition to the exported surface is the field `Configuration.DPoPChallengeDrainLimit`; callers need no change.

### Fixed

- **A large request body no longer loses the nonce challenge.** A request whose body was larger than the web server's allowance for unread body (256 KiB), sent with no nonce or a stale one, was answered with the challenge before the body was read; the answer was written and the server then closed the connection, so the caller could lose it and return a transport error instead of repeating the request with the nonce. The middleware now reads the rest of the body and discards it, up to a limit, before it answers a challenge, so the answer arrives on a connection that stays open and the caller's retry works as it does for a small body. A service gets this by taking the version. Only the challenge is affected: a request refused for any other reason (no token, a token or a proof that does not verify) is answered without reading its body.
- **New setting `DPoPChallengeDrainLimit`** (`dpop_challenge_drain_limit`, `DPOP_CHALLENGE_DRAIN_LIMIT`), in bytes, default 64 MiB: the most of a body that is read for this. A body whose declared length is above it is not read, and a caller sending one can still lose the challenge as before. `0` turns the reading off; a negative value is refused. A service that takes uploads above 64 MiB raises it.

### Changed

- **A proof without a nonce is challenged only after its key is matched to the token.** Before, the middleware challenged first and compared the proof's key with the key the token is bound to afterwards, so a caller holding a token without its key was challenged. It is now refused (401, no `DPoP-Nonce`), as a proof with a wrong key already was when it carried a nonce. A caller that holds the token's key sees no difference.

## v0.47.0

Additions only. A service that passes no products and no accounts sends the same document and asks for the same scopes as in v0.46.0, and every exported symbol it uses is unchanged.

### Added

- **A declaration can carry products and the caller's own account** (`declare`): the types `Product`, `Give`, `Account` and `Level`, and the `Config` fields `Products` and `Accounts`. A product names the services it gives (each with an optional feature) and the products it needs; an account names the product it is in and the levels it holds, and is always the caller's own. `New` refuses what the register refuses (at most 20 products and 20 accounts, 1 to 50 gives, at most 20 needs and 50 levels, no repeated key, pair or level, a product never needing itself, one account per product, display names of 1 to 200 characters with no control character), and it no longer needs a set when a product or an account is given, so a program that only attaches its account declares no service.
- **Three more scopes** are asked when products or accounts are given: `declare-product:<key>`, `declare-give:<service>` (only for a service the same document does not declare) and `declare-account:<product>`.
- **An entry that waits is asked again sooner.** When the register accepts the document but an entry refers to something not registered yet (status `waiting`), the task sends again after `LongestPause` instead of `Repeat`, for as long as any entry waits. `OnDeclared` is still called, and the new `Config.OnWaiting` receives the waiting entries (`Waiting`: kind, key, reason). An answer that cannot be read counts as accepted, as before.

### Before you use it

- The receiving register must be a version that knows `products` and `accounts` before a service sends them; an older one refuses the whole document, permissions included.
- The service's client must be granted the new scopes it now asks for, or the token request fails and nothing is declared.

## v0.46.0

**Brings Azugo v0.50.** No source change in this library: every exported symbol, signature and behaviour is as in v0.45.0.

### Changed

- `github.com/gmb-lib/go-platform-kit` → v1.13.0.
- Azugo v0.50.2, Azugo Core v0.50.1 and fasthttp v1.79.0, with the remaining dependency graph refreshed. A service that takes this version inherits Azugo v0.50: `ctx.Body.Bytes()`, `ctx.Form.Values()`, `StringOptional()`, `FileOptional()` and `Files()` now return `(value, error)` and stop the build until the error is handled (answer it with `ctx.Error(err)`); the framework holds a request body to a limit (the route's `ctx.SetMaxBodySize`, else `SERVER_MAX_REQUEST_BODY_SIZE`, else 4 MiB) and answers 413 over it, so a route that takes larger uploads must set its own; a form or multipart body is read only when a handler asks for it; a gzip multipart body is held to the limit after unpacking.

## v0.45.0

Additions only: `asclient.Changes` and `asclient.CheckWorkspaceWrite`. A back-end that serves several organisations
per person should call `CheckWorkspaceWrite` instead of `CheckWorkspace` for a request that changes something, so a
write from a page that names no organisation is refused for a person in more than one. `CheckWorkspace` is unchanged.

## v0.44.0

Additions only, except one property: `Tokens` now holds a slice (`Memberships`), so two `Tokens` values can no
longer be compared with `==` or used as a map key. Code that compares `Tokens` with `==` must compare the fields it
needs. Nothing else a caller depends on moves, and there is no new dependency.

### Added

- **A sign-in can name an organisation** (`asclient`): `AuthorizationRequest.Tenant`, and
  `Client.AuthorizeURLForTenant` for a sign-in that asks for no ID token, send the organisation as one `tenant`
  parameter, encoded like every other. Empty sends nothing, and the addresses built without it are unchanged.
- **The token answer's list of organisations**: `Tokens.Memberships` (a `[]Membership` of `Tenant` and `Name`) holds
  what the authority sent at a code exchange, a sign-in exchange or a refresh, in its order: every organisation the
  person may act under at that moment. It is empty for a person in one organisation.
- **The page's organisation checked against the session's**: `asclient.WorkspaceHeader` (`Workspace-Id`),
  `OtherWorkspaceCode` and `CheckWorkspace(asked, held)`, which answers a `*WorkspaceRefusal` (status `409`, the code and a
  detail naming neither organisation) for a page opened for another one.
- **Telling "not a member" apart**: `NotMemberCode` and `NotMember(err)`, true for the authority's `403` refusal of
  an organisation the person is not in.

## v0.43.0

### Changed

- **`declare` asks for a scope per foreign level group**: besides one `declare:<key>` scope per service key, the
  token request now carries `declare-group:<group>` for each level whose group is not named like the service key it is
  declared under (each scope once, all sorted together and joined by a space; `declare.GroupScopePrefix` names the
  prefix). A level in a group named like its key adds nothing, and a document with no levels asks for exactly what it
  did before. The document, the request, the pauses and the handling of each answer are unchanged.
  **Before a service runs on this release, the deployment's client registry must grant its client every
  `declare-group:<group>` scope its levels need**; until it does, the token request is refused and the service
  declares nothing (it is reported through `OnError` and tried again, as before).

## v0.42.0

Additions only; the output of `Set.Section` and of the `permissions` command is unchanged for a Set that declares
no levels.

### Added

- **Levels on a `permissions.Set`**: `Set.AddLevels(...permissions.Rung)` attaches the rungs of a service's own role
  ladder (a scope group, a level name, an optional one-sentence description), each checked for shape (one lower-case
  word, no `:`, `/` or space) and refused when named twice; `Set.Levels()` answers them. A Set with levels renders them
  as `roles` in `Section()`.
- **One declaration document for several Sets**: `permissions.Declaration(sets...)` renders one service entry per
  Set, in the order given, with `roles` left out when a Set has none and `permissions` always present, the same
  bytes every time, and an error for two Sets under one service key; `permissions.ServiceKeys(sets...)` answers the
  keys.
- **The `declare` package**: `declare.New(doer, address, audience, config, sets...)` answers a task (`Name`, `Start`,
  `Stop`) that sends the declaration to the membership register as the service itself, `POST /api/v1/declarations`,
  with a token for the register's audience carrying exactly one `declare:<key>` scope per key in the document.
  `Start` returns at once. A failed call, an outage answer or a `429` is retried with a pause that doubles from
  `FirstPause` to `LongestPause`; a `200` is repeated after `Repeat`; any other answer is a refusal, reported as a
  `*declare.Error` with the status, the problem code and the detail, and retried only after `LongestPause`. The
  defaults are `DefaultFirstPause` (1 s), `DefaultLongestPause` (1 min) and `DefaultRepeat` (1 h).

### Changed

- The module is built with Go 1.27.4.

## v0.41.0

Additions only; nothing that exists changes.

### Added

- **The AI apps connected as assistants, in `asclient`**, each call made with the signed-in person's own token and
  the session's key, as `Identity` is: `OwnConnections` (the person's own assistants in the workspace their token
  names, each with its apps: `ID`, `App`, `ConnectedAt`, `LastUsed`, nil until a call went through),
  `SignOutOwnConnection(id)`, and, for a workspace's administrator, `AssistantConnections(assistant)`,
  `SignOutAssistantConnection(assistant, id)` and `EndAssistantConnections(assistant)`. A refusal is an `*Error`
  with the authority's own body; a sign-out is done only on `204`. A name or key that is empty, or would leave its
  path segment, is refused before anything is sent.

## v0.40.0

Additions only; nothing that exists changes.

### Added

- **`authclient.ExchangeDelegatedToken(ctx, audience, scope, subjectToken)`**: the on-behalf exchange of
  `AcquireDelegatedToken`, asking the authority every time and keeping nothing. For a subject token the authority may
  stop exchanging while it is still within its lifetime, such as an AI app's token whose connection was signed out: a
  token kept from an earlier answer would outlive that decision. A refusal is an `*Error`, as on every lane.

## v0.39.0

Additions only; nothing that exists changes.

### Added

- **`authclient.ExchangeKey(ctx, audience, scope, key)`**: exchanges an API key a caller presented for a token
  toward `audience` [RFC 8693 §2.1], the client authenticating with its own credentials and DPoP proof as for every
  exchange, the key named with its own type. It answers the token and the lifetime the authority gave it and caches
  nothing; the token is bound to the client's key, so `DoWithToken` presents it. An empty key is refused before
  anything is sent.
- **`authclient.Error.RetryAfter`**: the `Retry-After` header of a refusal from the token endpoint, empty when it had
  none, so a caller can pass a refusal for load on as it came [RFC 9110 §10.2.3].
- **`apikeys.TokenType`** (`urn:gmb:params:oauth:token-type:api-key`): the subject token type that names a key in a
  token exchange, for the client that sends one and the authority that checks it [RFC 8693 §3].
- **`Scheme.Presented(key)`**: reads a presented key by its shape alone (scheme, lengths, alphabets) and holds it as a
  `Secret`, deriving nothing and looking nothing up; every refusal is `ErrInvalid` and names nothing of the input. For
  a service that hands keys on to be checked elsewhere.

## v0.38.0

One package is added; nothing that exists changes.

### Added

- **`apikeys`: API keys for programs** — an integration's or an assistant's own key, made here, stored only as an
  argon2id hash [RFC 9106 §3.1], and checked behind a rate limit and a cap on concurrent derives:
  - `NewScheme(Config)` names a key family: its scheme (the key's first part), the parameters keys are minted with
    (19 MiB, two passes, one lane by default, and never weaker than that), and the floor and ceiling a stored
    string's parameters must sit between (the defaults, and the second recommended option of [RFC 9106 §4]).
  - `Scheme.Mint()` makes a key `<scheme>_<lookup>_<secret>`: a lookup part of 40 random bits in Crockford's Base32,
    stored in clear and held unique by the store; a secret of 192 random bits in base64url [RFC 4648 §5], never
    stored; and the PHC string to store in its place. `Minted.Key` prints, marshals and logs as `[redacted]`;
    `Reveal` returns it.
  - `Scheme.NewVerifier(lookup, VerifierConfig)` and `Verifier.Verify(ctx, caller, key)` check a presented key: the
    caller's limit first (a `MemoryLimiter` of 60 attempts a minute unless another `Limiter` is given; the caller
    must be a non-empty identity the client cannot choose, such as the connection's address), then the key's shape,
    the lookup, a derive slot (4 at once by default, refused at once when full), one derive and a constant-time
    comparison. A wrong, an unknown and a malformed key each cost the same one derive.
  - Stored strings are read strictly; one that is malformed or outside the floor and ceiling is `ErrStoredHash`, never
    a panic, and the key is not accepted. A key stored below the scheme's current parameters in any field verifies
    and hands back `Result.Rehash`, raised where below and lowered nowhere, with `Result.Replaces`, the stored string
    it replaces.
  - An optional success cache (`CacheTTL`, `CacheSize`) for services that check a key on every request; an entry is
    bound to the stored string it passed against, and the lookup still runs on every check.
  - `ErrInvalid`, `ErrLimited`, `ErrBusy`, `ErrStoredHash`, `ErrUnavailable`; `HTTPStatus(err)` maps them to 401, 429
    [RFC 6585 §4], 503 [RFC 9110 §15.6.4] (also for a check cut short by its context) and 500, and
    `RetryAfter(err)` gives the delay for `Retry-After`
    [RFC 9110 §10.2.3].
- **`golang.org/x/crypto` is now a direct dependency**, at the version already in the module graph (v0.58.0); only its
  `argon2` package is imported.

## v0.37.0

A breaking change: the client's step-up and card sign-in calls are removed, because the authority no longer serves
them.

### Removed

- **Breaking change: `asclient.Client.StepUp` and `asclient.StepUpRequest`.** The authority has no step-up any more;
  a session's method is fixed by its sign-in. A back-end that needs another proof starts a fresh sign-in naming the
  way it wants (`AuthorizationURL` with `ACRValues`) and redeems it with `ExchangeSignIn`, which makes a new session.
- **Breaking change: `WebEIDChallenge`, `WebEIDChallengeWithNonce` and `WebEIDLogin`.** The authority reads the ID
  card on its own sign-in page, so a card sign-in is a redirect sign-in naming `webEid`, like any other way.

## v0.36.0

One behaviour changes: `AuthorizeURL` no longer sends `prompt=login`. Everything else is added.

### Changed

- **`asclient.AuthorizeURL` asks for no fresh sign-in.** It sent `prompt=login` on every sign-in, which an authority
  that honours `prompt` would turn into a new sign-in at its upstream provider every time, defeating any single
  sign-on. The requested method still wins without it: the authority refuses a sign-in completed with a method the
  request did not name. A caller that needs a fresh sign-in passes `MaxAge` of zero both to `AuthorizationURL` and to
  `ExchangeSignIn`'s check: `prompt` alone is a request, and only the checked authentication time proves it was met.

### Added

- **Sign-ins with an ID token** [OIDC Core §3.1.2.1], [OIDC Core §3.1.3.7]:
  - `asclient.WithIssuer(issuer)` names the authority's issuer identifier, as its discovery document states it.
  - `AuthorizationURL(AuthorizationRequest)` builds a redirect that asks for an ID token (`scope=openid`) with the
    caller's nonce, and `acr_values`, `prompt` and `max_age` when set.
  - `CheckIssuer(iss)` checks the browser's return names that issuer [RFC 9207 §2.4]; `ErrIssuer` otherwise.
  - `ExchangeSignIn(ctx, key, code, verifier, IDTokenCheck)` redeems the code and checks the ID token: the issuer,
    this client as the only audience, a subject and an issue time, expiry, an ES256 signature by a key the authority
    publishes (fetched from its JWKS and refetched on an unknown key id), the nonce, the method met among the ones
    named (`IDTokenCheck.ACRValues`), and the authentication time when an age was asked. An ID token that fails returns
    `ErrIDToken` and no tokens, and the session the exchange opened is revoked; a failed exchange returns its own error,
    as `ExchangeCode` does. It answers the token's subject, authentication time, method (`acr`), means (`amr`) and
    session id.
  - `WebEIDChallengeWithNonce` asks for an ID token from a card sign-in.
  - `Tokens.IDToken` carries the raw token; read it only through `ExchangeSignIn`.

### Migrating

- **A back-end that signs people in** passes `WithIssuer`, keeps a nonce with each sign-in, builds the redirect with
  `AuthorizationURL`, checks the return with `CheckIssuer` before redeeming its code, and redeems with
  `ExchangeSignIn`, establishing its session only when that succeeds. It needs an authority that answers ID tokens
  and names itself in its returns; until then keep `AuthorizeURL` and `ExchangeCode`.
- **A back-end that relied on `prompt=login`** for a fresh sign-in passes `MaxAge` of zero to `AuthorizationURL` and to
  the check, so the answer's authentication time proves it.

## v0.35.0

Nothing breaks for a caller that already builds on v0.34.0.

### Added

- **`asclient.WithClientSecret(secret)`** makes the sign-in client confidential. It then proves itself at every call
  it makes as itself: by HTTP Basic on `ExchangeCode`, `Refresh` and `Revoke`, the client id and the secret each
  form-encoded first, as the Basic scheme for client authentication requires; and as `client_secret` in the body of
  `StepUp`, whose `Authorization` header carries the person's access token. The secret never travels in a form.
  Without the option the client is public and sends no secret, as before.
- **`authclient.Configuration.AlsoAcceptedAudiences`**: further audiences an inbound token may name instead of
  `ServiceAudience`; any one suffices. For a service that answers for several audiences. Unset, only
  `ServiceAudience` is accepted, as before, and an empty entry accepts nothing.

### Migrating

- **A back-end that signs people in** passes its secret with `WithClientSecret` when the authority registers its
  sign-in client as confidential, and not before: the authority must take client authentication at its token,
  revocation and step-up endpoints.
- **A service that answers for several audiences** lists the others in `AlsoAcceptedAudiences`.

## v0.34.0

Nothing breaks for a caller that already builds on v0.33.0.

### Added

- **`Tokens.Capabilities`** (`*asclient.Capabilities`, with `asclient.Seal`) carries the signing-capability set the
  Auth Service answers on a code exchange: `sign_identity_id`, `signing_certificate`, `auth_certificate`, `seals`
  and `seals_known`. It is nil when the answer has none, which means "unknown", never "none"; a refresh never
  carries it. The certificates carry personal data: keep them with the session, never log them.

### Changed

- **`SerialFromToken` answers the identity code in the spelling codes are compared in** (`identitycode.Key`) instead
  of the claim as written. A code the Auth Service issued is already in that spelling, so its answer is unchanged;
  a claim spelt another way (lower case, split, padded) now matches the stored record it names.

### Migrating

- **A back-end that keeps its own copy of these types** decodes the token answer with `asclient.Tokens` and drops the
  copy; the JSON names are the same.
- **A caller that canonicalised `SerialFromToken`'s answer itself** may drop that step; doing it twice is harmless.

## v0.33.0

**Breaking for every `asclient` caller that signs out or steps up.** The browser's sign-out address no longer carries
the session's refresh token, and the session is ended server to server instead. It needs an Auth Service that serves
`POST /revoke` and names a step-up's session by `refresh_token`.

### Added

- **`Client.Revoke(ctx, key, refreshToken)`** ends the session at the Auth Service ([RFC 7009]): it posts the
  refresh token as this client, with a proof of possession of the session key, and answers the server's nonce
  challenge once. A token the Auth Service no longer holds counts as success; a refusal (another client's token, a
  proof of another key) or an outage comes back as an `*Error` carrying the status.

### Changed

- **`Client.LogoutURL(redirectURI, sid)` is replaced by `Client.BrowserLogoutURL(redirectURI, loginMethod)`.** The
  address carries `client_id`, `redirect_uri` and, when known, `login_method`, and nothing that names the session. The
  method has a new name on purpose: a call that passed the refresh token to the old one would otherwise still compile
  and put the token in the address.
- **`StepUpRequest.SessionID` (`session_id`) is now `StepUpRequest.RefreshToken` (`refresh_token`).**
- **A step-up's `ExchangeCode` answers no refresh token** (`Tokens.RefreshToken` is empty): keep the one the session
  holds.

### Migrating

A sign-out becomes:

```go
_ = as.Revoke(ctx, key, sess.RefreshToken) // end it at the authority; a refusal is logged, never fatal
redirect := as.BrowserLogoutURL(postLogoutURL, sess.LoginMethod)
```

- **Every back-end that signs a person out** replaces its `LogoutURL` call with the two lines above. Ending its own
  session does not wait on `Revoke`: a refusal or an outage is logged, and the browser still leaves.
- **A back-end that steps a session up** sets `StepUpRequest.RefreshToken` and keeps the refresh token it holds when a
  step-up's exchange answers none.

## v0.32.0

Two additions to `authclient.Client`, for a caller that mints its own token for a call. Nothing existing changes.

### Added

- **`Client.Thumbprint()`** answers the JWK thumbprint (RFC 7638) of the client's own DPoP key. A token minted for
  this client's calls carries it as `cnf.jkt`, so the proofs the client signs for that token are accepted.
- **`Client.DoWithToken(ctx, nonceKey, token, method, url, header, body)`** is `DoService` with a token the caller
  already holds, instead of one fetched from the token endpoint, which is not asked. The request gets the same fresh
  DPoP proof, resource-nonce retry and correlation id as every other call, and the answer comes back as it was given,
  a refusal included. An empty token is refused before anything is sent.

  The case it is for: an authorization server asking another service about the person it is signing in, with a
  token it signed itself naming that person, so the callee answers for the token's subject alone.

  ```go
  tok := mintFor(person, "svc:rolebyte", "membership:resolve", ac.Thumbprint())
  res, err := ac.DoWithToken(ctx, "svc:rolebyte", tok, http.MethodPost, signInURL, nil, nil)
  ```

## v0.31.2

Dependencies updated; the module's **Go 1.27.3 requirement is unchanged**. No library source or public API changed.

### Changed

- `azugo.io/azugo` → v0.40.2, `azugo.io/core` → v0.40.1, `go-platform-kit` → v1.11.5,
  `go-jose/v4` → v4.1.6, and `fasthttp` → v1.77.0. Their transitive dependencies were refreshed.

## v0.31.1

A token exchanged on a person's behalf is no longer handed out for **another token of the same person**. No
signature changes; a service picks the fix up by bumping.

### Fixed

- **The delegated-token cache is keyed on the subject token, not the person.** `AcquireDelegatedToken` (and so
  `GetJSONOnBehalf`, `PostJSONOnBehalf` and `DoServiceOnBehalf*`) cached a token exchanged for a person under the
  audience, the scope and the person's subject. A person in two organisations who switched from the first to the
  second, or who signed in again more strongly, could be served the token exchanged for the earlier one, which
  still carried the earlier organisation and sign-in. The key is now the audience, the scope and a SHA-256
  fingerprint of the subject token, so every claim the token carries goes with it. The `subjectSub` argument is
  kept and no longer used for the key.
- **No reuse past the subject token's expiry.** The authority mints an exchanged token for its own lifetime, which
  can outlast the token it was exchanged for. A cached token is now not handed out once the subject token has
  expired; the next call asks the authority. A subject token whose expiry cannot be read is not cached at all.
- **Entries that can no longer be served are removed** whenever a new token is stored, so per-token keys do not
  grow the cache for the life of the process.

### What it means for a caller

One exchange per subject token per audience and scope, where it was one per person. An edge that renews a person's
token every few minutes exchanges once more per renewal.

### Changed

- **The module declares `go 1.27.3`** (was `1.27.2`). Go 1.27.3 fixes GO-2026-6809 in `crypto/x509`, which this
  library's code reaches under 1.27.2 (`govulncheck`: one finding before the move, none after). Raise your own
  module's `go` directive to `1.27.3`.

## v0.31.0

A route can now tell **which client brought a request**, not only whom it is for. Nothing a service already
reads changes; a service that does not use the new function behaves as before.

### Added

- **The delegation chain reaches the request's user.** On a token minted on behalf of its subject (token
  exchange), the user the inbound gate builds now carries the claim `act`: the services acting for the subject,
  the one presenting the token first, then each one before it. A token with no actor carries no `act` claim, as
  before.

  A token whose `act` is `{"sub": "svc:portal-api", "act": {"sub": "svc:gateway"}}` gives
  `ctx.User().Claim("act")` = `["svc:portal-api", "svc:gateway"]`.
- **`claims.ActingClient(u)`** names the client that presented the token: the first of the `act` chain on a
  delegated token, the `client_id` on a service's own token, and `""` on a person's own token or for no user. It
  takes any value with `ClaimValue(name ...string) string` (the new `claims.ClaimReader`), which azugo's user
  satisfies, so it is called as `claims.ActingClient(ctx.User())`.
- **`(*claims.Actor).Chain()`** lists the chain, the presenting service first; an actor naming nobody ends it.

### For a service that limits a route to some clients

Compare `claims.ActingClient(ctx.User())` with the clients you allow. The subject is unchanged — it is still
the person on a delegated token — so the existing permission checks keep working beside it.

## v0.30.0

A role copied by `placement` now carries its **names in other languages**, so a service can name a
role to each reader in the reader's language. Nothing else changes; a service that does not read
the new field behaves as before.

### Added

- **`placement.Role.Labels`** (`map[string]string`, JSON `labels`): the role's name in other
  languages, keyed by language, as the membership register keeps them. `Name` stays the name as the
  tenant entered it. The register's role definitions are read with it:

  ```json
  {"roles": [{"id": "r1", "seed": "worker", "name": "Strādnieks", "labels": {"en": "Worker"},
              "description": "", "permissions": ["projects/task:view"]}]}
  ```

  gives `Role{ID: "r1", Seed: "worker", Name: "Strādnieks", Labels: map[string]string{"en": "Worker"}, …}`.

### Changed

- **`Labels` is empty, never nil**, when the register answers no names for a role — including a
  register that predates them — so a store that writes the role as JSON writes `"labels": {}`, not
  `null`.
- **An answer whose `labels` is not a language-to-name object** (a string, a list, a name that is
  not text) is refused like any answer that cannot be read: `Definitions` returns an error and the
  keeper keeps the copy it holds.

### For a service that keeps the copy

- `Store.Replace` receives `Labels` on every role. To show a role's other names, keep them beside
  the name in your copy; a store that ignores them keeps working as before.
- A names-only change reaches the copy when the register's version for the tenant moves with it.

## v0.29.1

A security and dependency release with two things to act on: **this library now needs Go 1.27.2**,
and it **requires azugo v0.40.0 and go-platform-kit v1.11.4**, which your service inherits when it
takes this version. Nothing this library does behaves differently.

### Changed

- **The module declares `go 1.27.2`** (was `1.27.0`). Go 1.27.2 fixes standard-library
  vulnerabilities that this library's code reaches under 1.27.0. `govulncheck` found eight it calls
  before the move and none after it: GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6613 and
  -6617, in `net/http`, `crypto/tls`, `net/textproto` and `mime/multipart`. Raise your own module's
  `go` directive to `1.27.2`; from there the go command downloads and uses that toolchain by itself.
  CI that reads `go-version-file: go.mod` follows with no workflow edit.

- **`azugo.io/azugo` and `azugo.io/core` → v0.40.0** (were v0.38.1), with **`go-platform-kit` →
  v1.11.4**. None of azugo's changes reaches this library's code: it sets no cookies, issues no
  redirects and implements no azugo cache. What azugo v0.40.0 changes for a service (outbound calls
  stop at the request deadline, cookies found by their bare name, `303` after a non-GET redirect, a
  wider cache interface, one more cache at start) is listed in the `go-platform-kit` v1.11.4 notes.

### Notes

- **Also moved:** `go-redis` → **v9.23.0**, `fasthttp` → **v1.75.0**, `otelhttp` → **v0.72.0**, and
  indirect modules with them, OpenTelemetry → v1.47.0 among them.

- **CI's linter moved to golangci-lint v2.14.0** (was v2.13.1). The earlier release cannot read Go
  1.27.2's compiled standard library and stops before linting anything. No code changed with it.

- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**, and the fuzz target for 30 seconds with no
  failing input; `govulncheck` reports nothing this library calls.

## v0.29.0

### Added — `permissions`: a third plane, `Chart`

A permission held by a position in a tenant's chart of authority, relative to the tree, is declared with
`Plane: permissions.Chart`. It lifts what the people below the holder already see; it is never ticked on a role
or a user type and never seeds a role, so it must be ordinary in class and without seeds, or the service stops
at load. The test kit's *declared is checked* rule skips it, since a service reads it from the viewer's reach
and not on a route. Nothing existing changed. A membership register must accept the plane `chart` before a
section that declares one is applied to it.

### Added — `chart`: a service's copy of who is below whom

A service that lets a person see what the people below them in the chart see keeps a copy of the tree as a list,
and this package keeps it current and honest the way `placement` keeps the roles': the register is asked every few
seconds with the version held (a `304` while nothing changed), a changed answer replaces the copy in one
transaction the service's store makes atomic, and a copy is trusted for one window after it was last confirmed
and no longer. A move in the chart is seen within one interval; a copy past the window lifts nothing, and `Ready`
names the tenants it concerns. The register is reached as the service itself with the level `membership:chart`.

## v0.28.0

### Added — `permissions`: a family of rights, one per field

A service whose tenants add fields of their own, and choose which roles see a field's values, now declares one
family per kind of field instead of one right per field it cannot know in advance:

```go
{Feature: "task", Act: "viewField", Description: "See the value of a restricted field on a task",
    Class: permissions.PerField, Plane: permissions.Object},
```

A field's right is the family, `@`, the field's key and a generation the field counts up each time it is
restricted: `projects/task:viewField@rate.2`. It is held only as a tick on a role, reaches the service through
`placement` like any other key (a placement's `Keys` carry it as it travels), and never rides a token. The bare
family is the administrators', on their token, and means every field of the kind; a placement holding one field's
right does not hold the family. A per-field family must be on the object plane and seeds no role, or the service
stops at load.

The test kit's *declared is checked* rule skips a per-field family, since the service checks it on each value it
answers rather than on a route. Nothing existing changed. A membership register must accept the class `perField`
before a service's section that declares one is applied to it.

## v0.27.0

### Added — `placement`: a service's copy of a tenant's roles, for roles it places on its own objects

A service that lets a tenant put a person on one of its own objects with one of the tenant's roles needs to know
what each role carries there without asking the membership register on every request. This package keeps that copy:
it asks the register every few seconds with the version it holds (a `304` while nothing changed), hands a changed
answer to the service's store to replace in one transaction, trusts a copy for one window after it was last
confirmed and no longer, and reports how many times the service placed each role so a role in use is never deleted.
A role the register created with the tenant carries a `Seed` ("manager") that never changes, so a service picks a
default role by seed and never by its name.

### Added — `permissions`: the roles a new tenant starts with

A permission may now name the roles the membership register creates with every new tenant that hold it, so a tenant
opened today has working roles before anybody makes one:

```go
{Feature: "task", Act: "create", Description: "Add a task",
    Class: permissions.Ordinary, Plane: permissions.Object, Seeds: []string{"worker", "manager"}},
```

Only an ordinary permission on the object plane may carry seeds; anything else stops the service at load. The
register document carries them as `seeds`, which a register must accept before a service's section that uses them
is applied to it.

```go
reg, _ := placement.NewRegister(authClient, "http://membership:8080", "membership", "projects")
keeper, _ := placement.New(reg, store, placement.Config{})
go keeper.Run(ctx)
```

Nothing existing changed. A service adopting it implements `placement.Store` over its own data and passes
`keeper.TrustedSince()` to wherever it checks a placement; its client needs `membership:definitions` and
`membership:placements` and a membership in each tenant it serves.

## v0.26.0

### Added — `permissions`: the acts a service enforces, declared once and checked on every route

A service that checks permissions on its routes kept three things in step by hand: the list it registers with
the membership register, the checks its routes make, and a test that the two agree. This package holds all
three, so a service writes only its list:

```go
var Permissions = permissions.MustNew("projects", "Project and workflow engine", []permissions.Permission{
    {Feature: "task/comment", Act: "add", Description: "Comment on a task",
        Class: permissions.Ordinary, Plane: permissions.Object,
        Labels: map[string]string{"lv": "Komentēt uzdevumu"}},
})

gate := Permissions.Gate(recordRefusal)
v1.Post("/tasks/{id}/comments", gate.OneOf(permissions.Levels("projects", "log", "write"), r.commentAdd,
    Permissions.Declared("task/comment", "add")))
```

- `Declared` stops the service at load when a route checks an act the list does not declare.
- The route gate passes one of the permissions or all of them, beside an optional level of the service's own
  ladder, and records what each route accepts.
- `Section()` and `Command()` render and print the list as the membership register's configuration section. Each
  entry carries its `plane` (`tenant` or `object`), its `labels` per language and its `retired` mark, which the
  register reads from the release that accepts them; an older register refuses a declaration carrying them.
- A library's permissions join the service's under the service's key, covered by the same checks.
- `permissionstest.Check` fails a build whose routes and list disagree in either direction.

**Nothing existing moves.** It is a new package, and `github.com/spf13/cobra` becomes a direct requirement (it was
already required, indirectly).

## v0.25.0

### Added — a service account that is a member of an organisation can name it when asking for a token

Some service accounts are also **members of an organisation**, and act for one. The authority has
always accepted a `tenant` on the client-credentials grant — it resolves that membership and puts the
organisation in the token — but this library never sent one, so a caller that needed a tenant-named
token had to build the token request itself and re-implement DPoP proofs, caching and rotation to do it.

```go
// Unchanged, and still what every existing caller gets: no organisation named.
tok, err := c.AcquireServiceToken(ctx, "svc:document", "documents:write")

// Acting for one organisation.
tok, err := c.AcquireServiceTokenForTenant(ctx, "svc:document", "documents:write", tenantID)

// And the whole call in one hop.
res, err := c.DoServiceForTenant(ctx, "svc:document", "documents:write", tenantID,
    http.MethodPost, url, header, body)
```

**Nothing existing moves.** `AcquireServiceToken` now delegates with an empty organisation, and an
empty organisation sends no field at all — a `tenant=` on the wire would be a request to act for an
organisation named `""`, which is not the same as not naming one.

### The organisation is per CALL, and it is part of the token cache key

Both of those are load-bearing, so they are stated rather than left to be discovered.

**Per call, not per client.** One service commonly acts for many organisations — a single edge serving
every tenant is the ordinary shape — so an organisation configured once on the client would be wrong
for most of its calls.

**In the cache key.** Tokens are cached per `(audience, scope)`; they are now cached per
`(audience, scope, organisation)`. Without that, a service acting for two organisations would be handed
the token minted for the first when it called for the second, and the callee would honour it — the
boundary those organisations rely on would be gone, silently, and only under load. The key is built so
a tenanted and an untenanted entry can never collide.

## v0.24.0

### Added — a refused outbound call can be read, instead of only logged

`authclient.Error` is a non-2xx answer to one of the calls the outbound helpers make. Until now such
an answer came back as a plain error with the status written into its message text, so a caller had
no way to tell *the service refused this request* from *the service was never reached* — and had to
report the worse of the two. On an edge that means a person who was given a true, actionable answer
is told instead that something is broken.

```go
_, err := ac.AcquireDelegatedToken(ctx, audience, scope, subject, subjectToken)

var refused *authclient.Error
if errors.As(err, &refused) && refused.Status < 500 {
    // The request was answered and declined. refused.Status is that answer and
    // refused.Body is the sender's own words — relay the refusal rather than
    // reporting an outage.
    relay(refused.Status, refused.Body)

    return
}
// Anything else really is a failure to reach the service.
```

**Nothing is required of you.** The type satisfies `error`, so every existing `if err != nil` behaves
exactly as before; reading the answer is opt-in through `errors.As`.

`Error.Hop` says which call answered — `authclient.HopToken` for the ask to the auth service's token
endpoint, `authclient.HopResource` for the call that carries the token on to the target service. One
helper call makes both, so a caller cannot tell them apart from the call site: a refusal at the first
is about your service's own standing, at the second about the request it went on to make. Today only
the token call reports this type; a resource call's non-2xx is still returned untyped, so treat a
`Hop` you did not expect as unhandled rather than assuming there is only one.

A request that was never answered — unreachable service, lost connection, expired deadline — is
deliberately **not** this type, and neither is a token answer that arrives malformed. Both are
failures to obtain an answer, not answers.

### Changed — the error message no longer repeats the answer's body

The message for a refused token call was `auth-client: token endpoint returned 403: {…the whole
body…}` and is now `auth-client: the token call responded 403`. **If you log this error, that log
line stops carrying the body.** The body did not disappear — it is on `Error.Body`, where reading it
is a decision you make rather than something that happens to every caller that logs an error. That
matters because the body is another service's wording and can describe the person the call was made
for, and an error message ends up in logs kept by callers who never chose to publish it.

If your log line depended on that detail, take it from the field:

```go
var refused *authclient.Error
if errors.As(err, &refused) {
    log.Warn("the register refused us", "status", refused.Status, "answer", refused.Body)
}
```

### Notes

- No dependency moved and no other behaviour changed. The gate is green on the new set: build, vet,
  `go mod tidy -diff`, `gofmt`, `golangci-lint` with 0 issues, and `go test -race` across all seven
  packages with 0 races.

## v0.23.1

Dependency maintenance with one thing to act on: **this library now needs Go 1.27**. No source
changed here and nothing it does behaves differently.

### Changed

- **The module declares `go 1.27.0`** (was `1.26.6`), so your own module has to be on Go 1.27
  before it can build against this one. A dependency's `go` line does **not** make the go command
  fetch a newer toolchain for you — measured both ways: a consumer whose own `go` directive is
  lower stops with a `requires go >= 1.27.0 (running go 1.26.6)` error, and it stops there with
  `GOTOOLCHAIN` on its `auto` default just as it does under `local`. Raise your own `go` directive
  to `1.27.0` first; from there the go command downloads and uses the 1.27 toolchain by itself, so
  nobody has to install Go by hand. CI that reads `go-version-file: go.mod` follows the bump with
  no workflow edit — a workflow naming a Go version in the YAML needs that line changed.

### Notes

- **`github.com/gmb-lib/go-platform-kit` → v1.11.3** (was v1.11.2), which is itself a dependency
  release: it carries the same Go 1.27 requirement and no source change. Nothing this library takes
  from it moved.

- One indirect dependency moved and nothing here calls it: `github.com/molecule-man/go-brrr` →
  **v1.1.0**, the brotli implementation fasthttp pulls in. Relevant only if you audit dependencies
  or keep a bill of materials.

- The gate is green on the new set: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`, and
  `go test -race` across all seven packages with **0 races**; `govulncheck` finds nothing.

## v0.23.0

### Added — `identitycode` answers whether a code belongs to a person or to an organisation

`Code.IsNaturalPerson()` reports whether an identity code identifies a natural person. The standard
splits the identity types into two lists, and a certificate carries them in two different places: a
natural person's code in the subject's `serialNumber`, a legal person's in its
`organizationIdentifier`. That split decides what a code can be used for — wherever a code has to
name somebody who will later authenticate, only a natural person's code can ever be matched, because
nobody authenticates as an organisation. Its electronic seal is a signing method its people reach for
after identifying themselves.

```go
c, err := identitycode.Parse(stored)
if err == nil && !c.IsNaturalPerson() {
    // a trade-register number: a valid identity, and one no login will ever answer to
}
```

It is false for anything the standard does not place with a natural person — an unrecognised type and
a zero `Code` included — because the question is asked in order to refuse, and a caller that cannot
tell whose code it holds has to refuse.

**If your code keeps its own list of which identity types are people, this replaces it.** The list
here is the standard's rather than this package's: it names every natural-person type the standard
defines, including the ones `identitycode` does not yet recognise, so admitting a further type later
does not silently change the answer. The behaviour of every existing call is unchanged, which is why
this is an addition and nothing else.

### Added — the editions the citations resolve against are pinned

`SPECREFS.md` now lists the standards this library cites and the exact edition each claim was checked
against, so a bracketed citation in a comment is resolvable by a reader who has never seen this
repository. No code changed.

### Added — every identity type is exercised, in both spellings a prefixed code arrives in

`identitycode`'s test suite now crosses **all five** recognised identity types — `PNO`, `NTR`, `PAS`, `IDC`,
`TIN` — with the separator, without it, and in lower case, asserting the canonical value, `Parse`, `Key` and
`Display` on each. **No behaviour changed**: this is coverage, and a consumer needs no action.

It is worth an entry because of what it found: a tax number (`TIN`) had **no vector at all** in this suite,
and an identity card (`IDC`) appeared only in a display case — so a code arriving under either was untested
on the one path that decides who a person is. Removing `IDC` from the recognised set is caught by nothing
else in the suite, which is how the gap was measured rather than assumed. The store side of the same rule
carries the identical matrix.

## v0.22.0

### Fixed

- **`identitycode.Display` no longer drops the country and the identity type.** It returned the bare national
  identifier for every code except a Latvian personal number, so `PNOEE-…`, `PNOLT-…`, `NTREE-…`, `PASEE-…`
  and `IDCEE-…` holding the same digits all rendered as one identical string — a person, a foreign namesake
  and an organisation's register number, indistinguishable on screen. The country is part of the identity: the
  same digits in two countries belong to two people.

  Where a country's own way of writing the number is known, that spelling is unchanged — a Latvian personal
  number still reads `XXXXXX-XXXXX`. Everywhere else `Display` now returns the code **exactly as stored**:

  ```go
  identitycode.Display("PNOLV-XXXXXXXXXXX")   // "XXXXXX-XXXXX"     (unchanged)
  identitycode.Display("PNOEE-XXXXXXXXXXX")   // "PNOEE-XXXXXXXXXXX"  (was "XXXXXXXXXXX")
  identitycode.Display("NTRLV-XXXXXXXXXXX")   // "NTRLV-XXXXXXXXXXX"  (was "XXXXXXXXXXX")
  ```

  **What it means for code that already uses it:** nothing renders differently for a Latvian personal number,
  which is the case the function was written for. Any other code now renders longer and carries its type
  prefix — a screen with a fixed-width field for it may need a look. A prefixed spelling was chosen over
  writing the country in front (`EE XXXXXXXXXXX`) deliberately: the canonicaliser reads a space or a hyphen as
  a separator, so a person retyping what they were shown would have had the country absorbed into the
  identifier and resolved to a **different key, with no error**. The stored spelling round-trips, and the fuzz
  test asserts it does.

## v0.21.0

### Added

- **New package `identitycode` — one spelling of an identity code, for storing, comparing and
  showing.** A signatory's identity code reaches a service written several ways: with the identity
  type and country a certificate or an identity provider puts on it (`PNOLV-XXXXXX-XXXXX`), with
  the separator dropped (`PNOLV-XXXXXXXXXXX`), as a person writes their national code
  (`XXXXXX-XXXXX`), as a form sends it once the separator is gone (`XXXXXXXXXXX`), or in the
  `LV/LV/XXXXXX-XXXXX` shape a cross-border login carries. Compared as text those are five
  different people, and the one who signed a document under one spelling could not find it under
  another.

  `Canonical(raw, country)` returns the single spelling to store — the identity type, the country,
  a hyphen, and the national code with its separators removed, upper-cased — so identity can be
  compared with plain equality:

  ```go
  stored, err := identitycode.Canonical(" pnolv-XXXXXX-XXXXX ", "")  // "PNOLV-XXXXXXXXXXX"
  stored, err = identitycode.Canonical("XXXXXX-XXXXX", "LV")         // "PNOLV-XXXXXXXXXXX"
  stored, err = identitycode.Canonical("XXXXXXXXXXX", "LV")          // "PNOLV-XXXXXXXXXXX"
  stored, err = identitycode.Canonical("LV/LV/XXXXXX-XXXXX", "")     // "PNOLV-XXXXXXXXXXX"

  identitycode.Display("PNOLV-XXXXXXXXXXX")                          // "XXXXXX-XXXXX"
  identitycode.Key(someValueOfUnknownProvenance)                     // the value to compare by
  ```

  `country` is a hint, and it is consulted **only** when the code names no country of its own — the
  country chosen on the screen it was typed into, the country in the signing certificate, the
  country recorded for the system that sent it. A country in the value always wins, and one that
  contradicts the hint is not an error: a caller's software may or may not put the country on the
  wire, and both have to work.

  **The country is never guessed.** A bare code with no country available is refused with
  `ErrCountryRequired` rather than filed under a default, because the same digits belong to
  different people in different countries and a wrong identity key is the wrong person's documents.
  The other refusals are `ErrEmpty`, `ErrCountryInvalid`, `ErrUnknownSemantics` (an identity type
  the package does not recognise — it recognises `PNO`, `NTR`, `PAS`, `IDC` and `TIN`),
  `ErrAmbiguous` (a code with no identity type that begins like one, which cannot be told from a
  code that has one) and `ErrMalformed`. Every one of them is a refusal instead of a guess: none
  carries the offending value, because an identity code is personal data and these errors reach
  service logs.

  Validation is shape only — no checksum, and no per-country length rule. A typed code is a
  reference to a person, and what settles who signed is the certificate they sign with, so a rule
  written for one country's format could only add ways to refuse a real foreign signatory.

  Nothing else in the library changed shape to accommodate the package, it calls nothing, and it
  needs no configuration.

### Changed

- **Dependencies moved up. No source change here, and none asked of you.** `azugo.io/azugo` and
  `azugo.io/core` → **v0.38.1**, `github.com/gmb-lib/go-platform-kit` → **v1.11.2**,
  `github.com/go-jose/go-jose/v4` → **v4.1.5**, `github.com/valyala/fasthttp` → **v1.74.0**. The
  gate is green on the new set: build, vet, `gofmt`, `go mod tidy -diff`, and `go test -race` across
  all seven packages with **0 races**, plus the fuzz target.

  `go-platform-kit` v1.11.2 is itself a dependency move with no source change of its own; its
  changelog covers what it carries, and the one item that reaches a running service is the next
  entry here.

- **The bump clears two `golang.org/x/crypto` advisories, and adds none.** It carries x/crypto from
  v0.55.0 to v0.57.0, which resolves **GO-2026-6354** and **GO-2026-6355** (both fixed upstream in
  v0.56.0). **GO-2026-5932** remains — it has no fixed version published, and it was already present
  on v0.55.0, so nothing new arrives with this release. `govulncheck` reports **0 vulnerabilities
  this library's code is affected by**, before and after: all three sit in required modules whose
  vulnerable paths are not called from here. Measured both ways — the same scan was run against the
  pre-bump tree to be sure the remaining advisory was carried forward rather than introduced.

- **The metrics endpoint no longer negotiates OpenMetrics** — an azugo change, and one that shows up
  in your monitoring rather than in your code. Up to azugo v0.38.0 a scraper sending
  `Accept: application/openmetrics-text` was answered with
  `Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8` and the `# EOF`
  terminator that format requires; from **v0.38.1** the endpoint always answers
  `Content-Type: text/plain; version=0.0.4; charset=utf-8` and writes no `# EOF`. Metric names,
  labels and values are unchanged. This library does not serve that endpoint — azugo does, in your
  service — but it arrives with this bump by two routes at once: this library requires azugo
  directly, and `go-platform-kit` v1.11.2 does too, binding azugo's metrics configuration for every
  service that uses it. **Check your scrape configuration before deploying** if it demands the OpenMetrics
  content type or uses `# EOF` to tell a complete scrape from a truncated one. The capability had
  been there since azugo v0.32.0.

- **What go-jose v4.1.5 changes for you: almost nothing, and here is why.** This library uses
  go-jose for exactly two things — `JSONWebKey` and `JSONWebKeySet`, so reading a JWK Set and
  taking key thumbprints. Token and DPoP-proof signatures are verified by `golang-jwt/jwt/v5`,
  restricted to `ES256`. Most of the release therefore lands in code this library never calls: a
  new curve check on go-jose's *own* ECDSA verification (`ES256` now requires a P-256 key, `ES384` a
  P-384 key, `ES512` a P-521 key), and empty-input plus CBC-HMAC key-size guards on its JWS and JWE
  parsing.

  What does touch the JWKS path is a rework of `JSONWebKey` unmarshalling: it now returns at the
  point of failure instead of assigning and checking afterwards. **The accept/reject outcome is
  unchanged** — the previous code already returned on that error immediately after its type switch,
  so no malformed key was ever accepted, and none is refused now that was not refused before.

  One API change is worth naming because it is a compile break rather than a behaviour one: the
  package variable **`RandReader` is now unexported**. Code that substituted it — typically a test
  injecting deterministic randomness — will not build against v4.1.5. Nothing in this library does,
  and nothing in any of its known consumers does either.

### Notes

- Repository hygiene, no effect on code that uses the library: a code of conduct was added, and the
  advisory DCO workflow was removed now that the check is enforced by the organisation's app and a
  branch ruleset.

## v0.20.2

### Changed

- **The inbound gate now says which check it refused on — in the service's own log, never on the
  wire.** A refused request answered `401` and logged one undifferentiated line, because the real
  reason was discarded: the JWT error naming expiry, audience, issuer, signature or an unknown key
  id was thrown away and replaced with a bare unauthorized, and the four separate DPoP failures
  (proof did not verify, proof key is not the token's key, replay, and a token that is not
  sender-constrained at all) all collapsed into one code. An expired service token and a forged one
  produced identical evidence, which makes a service dropping its own background writes effectively
  undiagnosable.

  Each refusal now carries a reason inward and the gate logs it at `warn` alongside the underlying
  error. **The response is unchanged** — same status, same body, same `WWW-Authenticate` — because
  telling a caller which check it failed hands an attacker half the answer; the reason is for the
  service that refused, not the one that was refused. Nothing to configure, and no behaviour change
  for a request that was going to be accepted.

  A `DPoP-Nonce` challenge is not affected: it is not a refusal but the protocol's own first-request
  handshake, and it stays on its existing path.

## v0.20.1

### Changed

- **`azugo.io/azugo` and `azugo.io/core` → v0.38.0, `github.com/gmb-lib/go-platform-kit` →
  v1.10.0.** No source change here: the platform-kit release is additive, and nothing in this
  library is affected by it.

  One thing in the framework release is worth knowing if you use azugo directly: `user.Basic`'s
  `MarshalJSON` **moved to a pointer receiver**, so marshalling a `Basic` *value* silently produces
  default field JSON instead of the custom form — no compile error. Nothing here holds that type by
  value.

### Notes

- The repository gained the open-source kit it was missing — `SECURITY.md`, `CONTRIBUTING.md`,
  a secret-scan configuration and the README sections pointing at them — plus this file.

---

The entries below were **reconstructed from git history** rather than written at the time, so they
say what each tag contains, not why it was decided.

## v0.20.0

- **New package `asclient`** — an OAuth 2.0 confidential-client for the browser login flow, with
  PKCE: `New(publicURL, internalURL, clientID, redirectURI, opts...)`, `WithHTTPClient`, and the
  `Tokens` / `Identity` results. Nothing else in the library changed shape to accommodate it.
- **New claim: `tenant`** (`claims.ClaimTenant`, `Claims.Tenant`). The organisation the user acts
  under, resolved at token issue; a deployment without a membership register mints no tenant. It is
  carried through on-behalf delegation like the identity code, so a multi-tenant resource service
  scopes by the tenant *from the token* rather than from request data.
- **The unknown-kid JWKS refresh is fixed, and rate-limited.** The refresh decision is now based on
  the cache version the miss was seen against, not on the cache's *age* — an unknown `kid`
  previously short-circuited on age, which meant a signing-key rotation was not picked up until the
  cache expired on its own. It now really does refetch, so rotation takes effect in flight. To stop
  that becoming a lever, an unrecognised `kid` costs at most one fetch per
  `DefaultMinRefreshInterval`, overridable with `jwks.WithMinRefreshInterval`.

  **If you are on v0.15.1 or earlier, this is the reason to bump.** Until this release, an inbound
  gate could keep rejecting tokens signed with a newly rotated key.

- **Versions v0.16.0 – v0.19.0 do not exist in this repository.** The repository was rebuilt and
  those four tags were not re-published; the changes they carried are contained in v0.20.0. A
  `go.mod` pinning one of them will not resolve — move to v0.20.0 or later.

## v0.15.1

- Documentation only: the Redis/Valkey TLS rule (`rediss://` selects TLS; `skip_verify` is not a
  switch that turns it on).

## v0.15.0

- **`Client.DoServiceWithTimeout` and `Client.DoServiceOnBehalfWithTimeout`** — the existing
  service-call and on-behalf-call shapes with an explicit per-call timeout, for a caller that must
  bound a hop itself rather than inherit the client's default.

## v0.14.1

- Documentation only.

## v0.14.0

- A type conversion at the DPoP verification call site, where the request method is handed to
  `dpop.Verify`. The value passed is the same request method; nothing changes for a caller.

## v0.13.0

- **The correlation id now rides outbound and background calls.** Both client paths set the
  correlation header from the calling context when one is present, so a callee logs under the same
  id as its caller instead of starting a new chain.

## v0.12.0

- **New claim: `serial_number`** (`claims.ClaimSerialNumber`, `Claims.SerialNumber`) — the eIDAS
  personal or legal identity code of the user (`PNOLV-…`), present on user tokens and carried
  through on-behalf delegation. It identifies the named party for non-repudiation, which is what
  lets a downstream service match a caller to, for example, an invited co-signer slot.

## v0.11.0

- **`Client.DoServiceOnBehalf`** — an arbitrary method/URL/body service call made on behalf of a
  subject, alongside the JSON-shaped helpers added in v0.10.0.

## v0.10.0

- **Delegated tokens (RFC 8693 token exchange).** `Client.AcquireDelegatedToken`, plus
  `GetJSONOnBehalf` and `PostJSONOnBehalf` for the common JSON hops; the `Actor` type and
  `Claims.Delegated()` for the receiving side, so a service can tell a delegated token from a
  direct one.

## v0.9.0 and earlier

- Not reconstructed. See the git history and the tag list.
