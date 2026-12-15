package claims

import (
	"errors"
	"testing"
)

const (
	testAssistantA = "svc:assistant-01HZX3K9M2N4P5Q6R7S8T9V0WX"
	testAssistantB = "svc:assistant-01HZX3K9M2N4P5Q6R7S8T9V0WY"
	testPerson     = "sub:01HZX3K9M2N4P5Q6R7S8T9V0WZ"
)

func TestAssistantOf(t *testing.T) {
	tests := []struct {
		name    string
		subject string
		chain   []string
		want    string
		err     error
		text    string
	}{
		{name: "nil chain", subject: testPerson},
		{name: "empty chain", subject: testPerson, chain: []string{}},
		{name: "chain of other services", subject: testPerson, chain: []string{"svc:bff", "svc:signflow"}},
		{name: "one valid assistant on a person", subject: testPerson, chain: []string{testAssistantA}, want: testAssistantA},
		{name: "one valid assistant among services", subject: testPerson, chain: []string{"svc:bff", testAssistantA, "svc:signflow"}, want: testAssistantA},
		{
			name: "two assistants", subject: testPerson, chain: []string{testAssistantA, testAssistantB},
			err: ErrAssistantTwice, text: "the pass names more than one assistant",
		},
		{
			name: "the same assistant twice", subject: testPerson, chain: []string{testAssistantA, testAssistantA},
			err: ErrAssistantTwice, text: "the pass names more than one assistant",
		},
		{
			name: "lower case key", subject: testPerson, chain: []string{"svc:assistant-01hzx3k9m2n4p5q6r7s8t9v0wx"},
			err: ErrAssistantShape, text: "the pass names an assistant this service cannot record",
		},
		{
			name: "25 characters", subject: testPerson, chain: []string{"svc:assistant-01HZX3K9M2N4P5Q6R7S8T9V0W"},
			err: ErrAssistantShape, text: "the pass names an assistant this service cannot record",
		},
		{
			name: "extra suffix", subject: testPerson, chain: []string{testAssistantA + "X"},
			err: ErrAssistantShape, text: "the pass names an assistant this service cannot record",
		},
		{
			name: "prefix alone", subject: testPerson, chain: []string{AssistantSubjectPrefix},
			err: ErrAssistantShape, text: "the pass names an assistant this service cannot record",
		},
		{
			name: "on a service subject", subject: "svc:x", chain: []string{testAssistantA},
			err: ErrAssistantForNonPerson, text: "an assistant acts only for a person",
		},
		{
			name: "on an empty subject", subject: "", chain: []string{testAssistantA},
			err: ErrAssistantForNonPerson, text: "an assistant acts only for a person",
		},
		{
			name: "on a blank subject", subject: "  ", chain: []string{testAssistantA},
			err: ErrAssistantForNonPerson, text: "an assistant acts only for a person",
		},
		{name: "no assistant on a service subject", subject: "svc:x", chain: []string{"svc:bff"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AssistantOf(tc.subject, tc.chain)

			if tc.err == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				if got != tc.want {
					t.Fatalf("assistant = %q, want %q", got, tc.want)
				}

				return
			}

			if !errors.Is(err, tc.err) {
				t.Fatalf("error = %v, want %v", err, tc.err)
			}

			if err.Error() != tc.text {
				t.Fatalf("error text = %q, want %q", err.Error(), tc.text)
			}

			if got != "" {
				t.Fatalf("assistant = %q on a refusal, want none", got)
			}
		})
	}
}

func TestIsPersonSubject(t *testing.T) {
	tests := []struct {
		subject string
		want    bool
	}{
		{testPerson, true},
		{"  " + testPerson + "  ", true},
		{"", false},
		{"   ", false},
		{"svc:signflow", false},
		{"  svc:signflow", false},
		{testAssistantA, false},
	}

	for _, tc := range tests {
		if got := IsPersonSubject(tc.subject); got != tc.want {
			t.Errorf("IsPersonSubject(%q) = %v, want %v", tc.subject, got, tc.want)
		}
	}
}
