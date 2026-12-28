package permissions

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
)

func serviceEntries(t *testing.T, sets ...*Set) []map[string]json.RawMessage {
	t.Helper()
	doc, err := Declaration(sets...)
	qt.Assert(t, qt.IsNil(err))
	var out struct {
		Services []map[string]json.RawMessage `json:"services"`
	}
	qt.Assert(t, qt.IsNil(json.Unmarshal(doc, &out)))

	return out.Services
}

// serviceLabels answers the labels of the Set's own entry as JSON, and "" when
// the entry has no such member.
func serviceLabels(t *testing.T, s *Set) string {
	t.Helper()
	raw, ok := serviceEntries(t, s)[0]["labels"]
	if !ok {
		return ""
	}
	var m map[string]string
	qt.Assert(t, qt.IsNil(json.Unmarshal(raw, &m)))
	b, err := json.Marshal(m)
	qt.Assert(t, qt.IsNil(err))

	return string(b)
}

func TestSetLabelsAreOnTheServiceEntryOfThatSetAlone(t *testing.T) {
	a, b := MustNew("reports", "Reports"), MustNew("projects", "Projects")
	qt.Assert(t, qt.IsNil(a.SetLabels(map[string]string{"lv": "Atskaites", "pt-BR": "Relatórios"})))

	entries := serviceEntries(t, a, b)
	var got map[string]string
	qt.Assert(t, qt.IsNil(json.Unmarshal(entries[0]["labels"], &got)))
	qt.Assert(t, qt.DeepEquals(got, map[string]string{"lv": "Atskaites", "pt-BR": "Relatórios"}))
	_, present := entries[1]["labels"]
	qt.Assert(t, qt.IsFalse(present))
	// The display name stays as it is: it is the name in a language with no label.
	qt.Assert(t, qt.Equals(string(entries[0]["displayName"]), `"Reports"`))

	// The register's document by hand is the same document.
	section, err := a.Section()
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsTrue(strings.Contains(string(section), `"lv": "Atskaites"`)))
}

func TestASetWithoutLabelsRendersNoLabelsMember(t *testing.T) {
	never := MustNew("reports", "Reports")
	none := MustNew("reports", "Reports")
	qt.Assert(t, qt.IsNil(none.SetLabels(map[string]string{})))
	for _, s := range []*Set{never, none} {
		_, present := serviceEntries(t, s)[0]["labels"]
		qt.Assert(t, qt.IsFalse(present))
	}
}

func TestSetLabelsReplacesAndNoneTakesThemAway(t *testing.T) {
	s := MustNew("reports", "Reports")
	qt.Assert(t, qt.IsNil(s.SetLabels(map[string]string{"lv": "Pārskati"})))
	qt.Assert(t, qt.IsNil(s.SetLabels(map[string]string{"et": "Aruanded"})))
	qt.Assert(t, qt.Equals(serviceLabels(t, s), `{"et":"Aruanded"}`))
	qt.Assert(t, qt.IsNil(s.SetLabels(nil)))
	qt.Assert(t, qt.Equals(serviceLabels(t, s), ""))
}

func TestSetLabelsKeepsItsOwnCopy(t *testing.T) {
	s := MustNew("reports", "Reports")
	given := map[string]string{"lv": "Atskaites"}
	qt.Assert(t, qt.IsNil(s.SetLabels(given)))
	given["lv"] = " changed "
	given["!"] = "added"
	qt.Assert(t, qt.Equals(serviceLabels(t, s), `{"lv":"Atskaites"}`))
}

func TestSetLabelsTakesTheLongestLabel(t *testing.T) {
	s := MustNew("reports", "Reports")
	qt.Assert(t, qt.IsNil(s.SetLabels(map[string]string{"lv": strings.Repeat("a", 256)})))
	qt.Assert(t, qt.IsNil(s.SetLabels(map[string]string{"zh-Hant-TW": "x"})))
}

func TestSetLabelsRefusesWhatAPermissionsLabelsMayNotBe(t *testing.T) {
	for _, tc := range []struct {
		name   string
		labels map[string]string
		says   string
	}{
		{"a tag in capitals", map[string]string{"LV": "x"}, "language tag"},
		{"a tag of one letter", map[string]string{"l": "x"}, "language tag"},
		{"a tag with an underscore", map[string]string{"pt_BR": "x"}, "language tag"},
		{"no tag", map[string]string{"": "x"}, "language tag"},
		{"an empty label", map[string]string{"lv": ""}, "label"},
		{"a blank label", map[string]string{"lv": "   "}, "label"},
		{"a leading space", map[string]string{"lv": " x"}, "label"},
		{"a trailing line end", map[string]string{"lv": "x\n"}, "label"},
		{"one byte too long", map[string]string{"lv": strings.Repeat("a", 257)}, "label"},
		{"one bad among good", map[string]string{"et": "good", "lv": ""}, "label"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := MustNew("reports", "Reports")
			qt.Assert(t, qt.IsNil(s.SetLabels(map[string]string{"de": "Berichte"})))
			err := s.SetLabels(tc.labels)
			qt.Assert(t, qt.IsNotNil(err))
			qt.Assert(t, qt.IsTrue(strings.Contains(err.Error(), tc.says)), qt.Commentf("%v", err))
			qt.Assert(t, qt.IsTrue(strings.Contains(err.Error(), "reports")), qt.Commentf("%v", err))
			// A refused call changes nothing.
			qt.Assert(t, qt.Equals(serviceLabels(t, s), `{"de":"Berichte"}`))
		})
	}
}
