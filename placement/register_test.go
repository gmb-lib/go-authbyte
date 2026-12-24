package placement

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/go-quicktest/qt"

	"github.com/gmb-lib/go-authbyte/authclient"
)

// fakeDoer answers one prepared response and records the call.
type fakeDoer struct {
	res *authclient.BackgroundResponse
	err error

	audience, scope, tenant, method, url string
	header                               http.Header
	body                                 []byte
}

func (f *fakeDoer) DoServiceForTenant(_ context.Context, audience, scope, tenant, method, fullURL string,
	h http.Header, body []byte,
) (*authclient.BackgroundResponse, error) {
	f.audience, f.scope, f.tenant, f.method, f.url, f.header, f.body = audience, scope, tenant, method, fullURL, h, body

	return f.res, f.err
}

func register(t *testing.T, d Doer) *Register {
	t.Helper()
	r, err := NewRegister(d, "http://membership:8080/", "membership", "projects")
	qt.Assert(t, qt.IsNil(err))

	return r
}

func TestNewRegisterRefusesWhatCannotWork(t *testing.T) {
	d := &fakeDoer{}
	for _, tc := range []struct {
		name     string
		doer     Doer
		base     string
		audience string
		groups   []string
		want     string
	}{
		{"no client", nil, "http://r", "a", []string{"g"}, `.*a client is required`},
		{"relative address", d, "membership", "a", []string{"g"}, `.*not an absolute address`},
		{"no audience", d, "http://r", "", []string{"g"}, `.*audience is required`},
		{"no groups", d, "http://r", "a", nil, `.*at least one scope group.*`},
		{"a key, not a group", d, "http://r", "a", []string{"projects/task"}, `.*is not a scope group`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRegister(tc.doer, tc.base, tc.audience, tc.groups...)
			qt.Check(t, qt.ErrorMatches(err, tc.want))
		})
	}
}

func TestDefinitionsKeepOnlyThisServicesPermissions(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Etag": {`"abc"`}},
		Body: []byte(`{"tenantId":"t/1","roles":[{"id":"r1","seed":"manager","name":"Manager","labels":{},` +
			`"description":"Everything",` +
			`"permissions":["workforce/person:view","projects/task:edit","projects/project:view","projects/task:edit"]},` +
			`{"id":"r2","name":"Storekeeper","labels":{},"description":"","permissions":["assets/asset:view"]}]}`),
	}}

	got, changed, err := register(t, d).Definitions(context.Background(), "t/1", "")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(changed))
	qt.Check(t, qt.DeepEquals(got, Definitions{Version: `"abc"`, Roles: []Role{{
		ID: "r1", Seed: "manager", Name: "Manager", Labels: map[string]string{}, Description: "Everything",
		Keys: []string{"projects/project:view", "projects/task:edit"},
	}, {
		// A role carrying nothing this service checks is still copied, holding no keys:
		// a placement of it must grant nothing rather than be refused.
		ID: "r2", Name: "Storekeeper", Labels: map[string]string{}, Keys: []string{},
	}}}))
	qt.Check(t, qt.Equals(d.url, "http://membership:8080/api/v1/tenants/t%2F1/role-definitions"))
	qt.Check(t, qt.Equals(d.method, http.MethodGet))
	qt.Check(t, qt.Equals(d.scope, ScopeDefinitions))
	qt.Check(t, qt.Equals(d.tenant, "t/1"))
	qt.Check(t, qt.Equals(d.audience, "membership"))
	qt.Check(t, qt.Equals(d.header.Get("If-None-Match"), ""))
}

// A field's right, a per-field family followed by "@", the field's key and its
// generation, is copied as it travels, under the service's own group only.
func TestDefinitionsKeepAFieldsRightAsItTravels(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Etag": {`"v2"`}},
		Body: []byte(`{"tenantId":"t1","roles":[{"id":"r1","name":"Lead","description":"",` +
			`"permissions":["projects/task:viewField@rate.2","workforce/person:viewField@grade.1","projects/task:view"]}]}`),
	}}

	got, _, err := register(t, d).Definitions(context.Background(), "t1", "")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(got.Roles[0].Keys, []string{"projects/task:view", "projects/task:viewField@rate.2"}))
}

// A role's names in other languages are copied beside the name as entered, so
// a service can name the role in each reader's language.
func TestDefinitionsCopyARolesNamesInOtherLanguages(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Etag": {`"v3"`}},
		Body: []byte(`{"tenantId":"t1","roles":[` +
			`{"id":"r1","seed":"worker","name":"Strādnieks","labels":{"en":"Worker"},"description":"","permissions":[]},` +
			`{"id":"r2","name":"Brigadier","labels":{"en":"Foreman","lv":"Brigadieris"},"description":"","permissions":[]}]}`),
	}}

	got, _, err := register(t, d).Definitions(context.Background(), "t1", "")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(got.Roles[0].Labels, map[string]string{"en": "Worker"}))
	qt.Check(t, qt.DeepEquals(got.Roles[1].Labels, map[string]string{"en": "Foreman", "lv": "Brigadieris"}))
	qt.Check(t, qt.Equals(got.Roles[0].Name, "Strādnieks"))
}

// A register that predates names in other languages answers none: the role is
// copied with no other names, never with a nil map a service would write as null.
func TestDefinitionsWithoutLabelsCopyNone(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Etag": {`"v1"`}},
		Body:       []byte(`{"tenantId":"t1","roles":[{"id":"r1","name":"Lead","description":"","permissions":[]}]}`),
	}}

	got, _, err := register(t, d).Definitions(context.Background(), "t1", "")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNotNil(got.Roles[0].Labels))
	qt.Check(t, qt.HasLen(got.Roles[0].Labels, 0))

	b, err := json.Marshal(got.Roles[0])
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.StringContains(string(b), `"labels":{}`))
}

// Names that are not a language-to-name object refuse the whole answer, and the
// copy the service holds stays as it was.
func TestDefinitionsWithMalformedLabelsAreRefused(t *testing.T) {
	for _, labels := range []string{`"Worker"`, `["Worker"]`, `{"en":1}`, `{"en":{"name":"Worker"}}`} {
		d := &fakeDoer{res: &authclient.BackgroundResponse{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Etag": {`"v1"`}},
			Body: []byte(`{"tenantId":"t1","roles":[{"id":"r1","name":"Lead","labels":` + labels +
				`,"description":"","permissions":[]}]}`),
		}}

		_, changed, err := register(t, d).Definitions(context.Background(), "t1", "")

		qt.Check(t, qt.ErrorMatches(err, `placement: read the roles: .*`), qt.Commentf("labels %s", labels))
		qt.Check(t, qt.IsFalse(changed))
	}
}

// answered is a register that answers one body of roles and assistants.
func answered(body string) *fakeDoer {
	return &fakeDoer{res: &authclient.BackgroundResponse{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Etag": {`"v1"`}},
		Body:       []byte(body),
	}}
}

// The tenant's assistants are copied with the roles each holds, in the
// register's order; a role id that no role answers is kept as it is.
func TestDefinitionsCopyTheAssistants(t *testing.T) {
	d := answered(`{"tenantId":"t1","roles":[{"id":"r1","name":"Lead","permissions":[]}],"assistants":[` +
		`{"key":"svc:assistant-01J00000000000000000000002","roleIds":["r1","unlisted"]},` +
		`{"key":"svc:assistant-01J00000000000000000000001","roleIds":["r1"]}]}`)

	got, _, err := register(t, d).Definitions(context.Background(), "t1", "")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(got.Assistants, []Assistant{
		{Key: "svc:assistant-01J00000000000000000000002", RoleIDs: []string{"r1", "unlisted"}},
		{Key: "svc:assistant-01J00000000000000000000001", RoleIDs: []string{"r1"}},
	}))
}

// A register that does not say which assistants the tenant has leaves the list
// nil, so a service can tell that from a tenant that has none.
func TestDefinitionsWithoutAssistantsLeaveThemUnknown(t *testing.T) {
	for _, body := range []string{`{"roles":[]}`, `{"roles":[],"assistants":null}`} {
		got, _, err := register(t, answered(body)).Definitions(context.Background(), "t1", "")

		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.IsNil(got.Assistants), qt.Commentf("body %s", body))
	}
}

func TestDefinitionsWithNoAssistantsSayThereAreNone(t *testing.T) {
	got, _, err := register(t, answered(`{"roles":[],"assistants":[]}`)).Definitions(context.Background(), "t1", "")

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsNotNil(got.Assistants))
	qt.Check(t, qt.HasLen(got.Assistants, 0))
}

func TestDefinitionsCopyAnAssistantWithoutRolesAsAnEmptyList(t *testing.T) {
	for _, member := range []string{`,"roleIds":[]`, `,"roleIds":null`, ``} {
		d := answered(`{"roles":[],"assistants":[{"key":"svc:assistant-01J00000000000000000000001"` + member + `}]}`)

		got, _, err := register(t, d).Definitions(context.Background(), "t1", "")

		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.HasLen(got.Assistants, 1))
		qt.Check(t, qt.IsNotNil(got.Assistants[0].RoleIDs), qt.Commentf("member %q", member))
		qt.Check(t, qt.HasLen(got.Assistants[0].RoleIDs, 0), qt.Commentf("member %q", member))
	}
}

// An assistant with no key refuses the whole answer, and nothing of it is
// handed on: the copy the service holds stays as it was.
func TestDefinitionsWithAnAssistantWithoutAKeyAreRefused(t *testing.T) {
	d := answered(`{"roles":[{"id":"r1","name":"Lead"}],"assistants":[` +
		`{"key":"svc:assistant-01J00000000000000000000001","roleIds":["r1"]},{"roleIds":["r1"]}]}`)

	got, changed, err := register(t, d).Definitions(context.Background(), "t1", "")

	qt.Check(t, qt.ErrorMatches(err, `.*an assistant with no key`))
	qt.Check(t, qt.IsFalse(changed))
	qt.Check(t, qt.DeepEquals(got, Definitions{}))
}

func TestDefinitionsSendTheVersionHeldAndReadA304AsUnchanged(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusNotModified}}

	_, changed, err := register(t, d).Definitions(context.Background(), "t1", `"abc"`)

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(changed))
	qt.Check(t, qt.Equals(d.header.Get("If-None-Match"), `"abc"`))
}

func TestDefinitionsRefusedAreTyped(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusForbidden, Body: []byte(`{"title":"no"}`)}}

	_, _, err := register(t, d).Definitions(context.Background(), "t1", "")

	var refusedErr *authclient.Error
	qt.Assert(t, qt.IsTrue(errors.As(err, &refusedErr)))
	qt.Check(t, qt.Equals(refusedErr.Status, http.StatusForbidden))
	qt.Check(t, qt.Equals(refusedErr.Body, `{"title":"no"}`))
}

func TestDefinitionsWithoutAVersionOrWithABadBodyFail(t *testing.T) {
	noTag := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusOK, Body: []byte(`{"roles":[]}`)}}
	_, _, err := register(t, noTag).Definitions(context.Background(), "t1", "")
	qt.Check(t, qt.ErrorMatches(err, `.*without a version`))

	bad := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusOK,
		Header: http.Header{"Etag": {`"x"`}}, Body: []byte(`not json`)}}
	_, _, err = register(t, bad).Definitions(context.Background(), "t1", "")
	qt.Check(t, qt.ErrorMatches(err, `.*read the roles.*`))

	noID := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusOK,
		Header: http.Header{"Etag": {`"x"`}}, Body: []byte(`{"roles":[{"name":"Worker"}]}`)}}
	_, _, err = register(t, noID).Definitions(context.Background(), "t1", "")
	qt.Check(t, qt.ErrorMatches(err, `.*a role with no id`))

	down := &fakeDoer{err: errors.New("dial tcp: refused")}
	_, _, err = register(t, down).Definitions(context.Background(), "t1", "")
	qt.Check(t, qt.ErrorMatches(err, `dial tcp: refused`))
}

func TestReportSendsTheWholeSetAndReadsTheUnknown(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusOK, Body: []byte(`{"unknown":["gone"]}`)}}

	unknown, err := register(t, d).Report(context.Background(), "t1", map[string]int{"r1": 3, "gone": 1})

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.DeepEquals(unknown, []string{"gone"}))
	qt.Check(t, qt.Equals(d.method, http.MethodPut))
	qt.Check(t, qt.Equals(d.scope, ScopePlacements))
	qt.Check(t, qt.Equals(d.url, "http://membership:8080/api/v1/tenants/t1/role-placements"))
	qt.Check(t, qt.Equals(d.header.Get("Content-Type"), "application/json"))

	var sent map[string]map[string]int
	qt.Assert(t, qt.IsNil(json.Unmarshal(d.body, &sent)))
	qt.Check(t, qt.DeepEquals(sent, map[string]map[string]int{"placements": {"r1": 3, "gone": 1}}))
}

func TestReportOfNothingIsAnEmptySet(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusOK, Body: []byte(`{"unknown":[]}`)}}

	_, err := register(t, d).Report(context.Background(), "t1", nil)

	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(string(d.body), `{"placements":{}}`))
}

func TestReportRefusedIsTyped(t *testing.T) {
	d := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusBadRequest, Body: []byte(`bad`)}}

	_, err := register(t, d).Report(context.Background(), "t1", map[string]int{"r1": 1})

	var refusedErr *authclient.Error
	qt.Assert(t, qt.IsTrue(errors.As(err, &refusedErr)))
	qt.Check(t, qt.Equals(refusedErr.Status, http.StatusBadRequest))

	down := &fakeDoer{err: errors.New("timeout")}
	_, err = register(t, down).Report(context.Background(), "t1", nil)
	qt.Check(t, qt.ErrorMatches(err, `timeout`))

	garbled := &fakeDoer{res: &authclient.BackgroundResponse{StatusCode: http.StatusOK, Body: []byte(`{`)}}
	_, err = register(t, garbled).Report(context.Background(), "t1", nil)
	qt.Check(t, qt.ErrorMatches(err, `.*read the report's answer.*`))
}

// An *authclient.Client is a Doer, so a service passes the client it already has.
var _ Doer = (*authclient.Client)(nil)
