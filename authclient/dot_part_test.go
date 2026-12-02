package authclient

import (
	"errors"
	"testing"

	"github.com/go-quicktest/qt"
)

// requireRefusalFor checks that path is refused with the answer a proof that
// does not verify gets, for the given reason, and that the caller is not told.
func requireRefusalFor(t *testing.T, path, reason string) {
	t.Helper()

	err := refuseDotPart(path)
	qt.Assert(t, qt.IsNotNil(err))

	var rf refusal
	qt.Assert(t, qt.IsTrue(errors.As(err, &rf)))
	qt.Check(t, qt.Equals(rf.reason, reason))
	qt.Check(t, qt.IsNil(rf.cause))

	var de dpopError
	qt.Assert(t, qt.IsTrue(errors.As(err, &de)))
	qt.Check(t, qt.Equals(de.code, "invalid_dpop_proof"))

	// The caller is not told which check failed.
	qt.Check(t, qt.Equals(err.Error(), errInvalidDPoP.Error()))
}

// A path with a dot part is refused with the answer a proof that does not verify
// gets, and the reason the service logs is its own.
func TestAPathWithADotPartIsRefusedForItsOwnReason(t *testing.T) {
	for _, path := range []string{
		"/x/..", "/x/.", "/x/%2e%2e", "/x/%2E", "/x/.%2e", "/x/..%2Fy", "/x/a%2F..%2Fy", "/x/a%2F.",
		"/x/%2e.", "/x/%2E%2E", "/x/%2F..", "/x/%2F.",
	} {
		t.Run(path, func(t *testing.T) {
			requireRefusalFor(t, path, reasonDotPart)
		})
	}
}

// A path with an escape that cannot be decoded is refused for its own reason,
// even when it also holds a dot part: the dot part cannot be ruled out, so the
// path is not let through.
func TestAPathWithAMalformedEscapeIsRefusedForItsOwnReason(t *testing.T) {
	for _, path := range []string{"/x/%zz", "/x/%2", "/x/%", "/x/../%zz", "/x/%zz/..", "/x/a%2"} {
		t.Run(path, func(t *testing.T) {
			requireRefusalFor(t, path, "the request path holds a malformed escape")
		})
	}
}

// A piece that only looks like a dot part is not one.
func TestAPathWithNoDotPartIsNotRefusedForOne(t *testing.T) {
	for _, path := range []string{
		"/", "/x", "/x/...", "/x/a..b", "/x/.a", "/x/..a", "/x/%252e%252e", "/x/a.b/c",
		"/x/%5C..", "/x/..;", "/x/a%2F%2Fb",
	} {
		t.Run(path, func(t *testing.T) {
			qt.Check(t, qt.IsNil(refuseDotPart(path)))
		})
	}
}
