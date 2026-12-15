package claims

import (
	"errors"
	"regexp"
	"strings"
)

// AssistantSubjectPrefix starts the key of an assistant: a named member of a
// workspace, one person's own, as which that person connects an AI app. It is a
// service subject (see ServiceSubjectPrefix) whose name starts with "assistant-".
const AssistantSubjectPrefix = ServiceSubjectPrefix + "assistant-"

// The refusals AssistantOf gives. Their texts are the sentences a service sends
// to the caller when it refuses a pass, so they are part of the library's
// surface and do not change.
var (
	// ErrAssistantTwice is returned when a pass's chain names more than one
	// assistant.
	ErrAssistantTwice = errors.New("the pass names more than one assistant")
	// ErrAssistantShape is returned when the chain names an assistant whose key
	// is not an assistant's shape.
	ErrAssistantShape = errors.New("the pass names an assistant this service cannot record")
	// ErrAssistantForNonPerson is returned when an assistant acts for a subject
	// that is not a person.
	ErrAssistantForNonPerson = errors.New("an assistant acts only for a person")
)

// assistantShape is an assistant's key and nothing else: the prefix, then a ULID
// in upper-case Crockford Base32.
var assistantShape = regexp.MustCompile(`^svc:assistant-[0-9A-HJKMNP-TV-Z]{26}$`)

// IsPersonSubject reports whether a token's subject names a person: it names
// someone, and is not a service's.
func IsPersonSubject(subject string) bool {
	subject = strings.TrimSpace(subject)

	return subject != "" && !strings.HasPrefix(subject, ServiceSubjectPrefix)
}

// AssistantOf names the assistant a pass was made through. An assistant is a
// member acting for one person: the person is the token's subject and stays the
// actor of what is done, and the assistant is read from the token's chain of who
// acts for the subject (see Actor.Chain), never from anything a caller sends.
//
// No assistant in the chain: "" and no error, the act is by hand. Exactly one of
// an assistant's shape on a person's subject: that assistant. A pass whose
// assistant could not be recorded truthfully is refused with ErrAssistantTwice,
// ErrAssistantShape or ErrAssistantForNonPerson; treating such an act as made by
// hand would be the one wrong answer.
func AssistantOf(subject string, chain []string) (string, error) {
	var assistant string

	for _, a := range chain {
		if !strings.HasPrefix(a, AssistantSubjectPrefix) {
			continue
		}

		if assistant != "" {
			return "", ErrAssistantTwice
		}

		if !assistantShape.MatchString(a) {
			return "", ErrAssistantShape
		}

		assistant = a
	}

	if assistant != "" && !IsPersonSubject(subject) {
		return "", ErrAssistantForNonPerson
	}

	return assistant, nil
}
