package dpop

import (
	"errors"
	"testing"
	"time"
)

const (
	testMethod = "POST"
	testURL    = "https://auth.example/token"
)

func mustProof(t *testing.T, accessToken, nonce string) (string, string) {
	t.Helper()

	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tp, err := Thumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}

	proof, err := GenerateProof(key, testMethod, testURL, accessToken, nonce)
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}

	return proof, tp
}

func baseOpts() VerifyOptions {
	return VerifyOptions{
		Method: testMethod,
		URL:    testURL,
		MaxAge: 60 * time.Second,
		Leeway: 5 * time.Second,
	}
}

func TestVerifyRoundTrip(t *testing.T) {
	proof, tp := mustProof(t, "access-token-123", "nonce-1")

	opt := baseOpts()
	opt.AccessToken = "access-token-123"

	res, err := Verify(proof, opt)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Thumbprint != tp {
		t.Fatalf("thumbprint mismatch: got %q want %q", res.Thumbprint, tp)
	}
	if res.Nonce != "nonce-1" {
		t.Fatalf("nonce mismatch: got %q", res.Nonce)
	}
	if res.JTI == "" {
		t.Fatal("expected a jti")
	}
}

func TestVerifyWrongMethod(t *testing.T) {
	proof, _ := mustProof(t, "", "")

	opt := baseOpts()
	opt.Method = "GET"

	if _, err := Verify(proof, opt); !errors.Is(err, ErrMethod) {
		t.Fatalf("expected ErrMethod, got %v", err)
	}
}

func TestVerifyWrongURL(t *testing.T) {
	proof, _ := mustProof(t, "", "")

	opt := baseOpts()
	opt.URL = "https://evil.example/token"

	if _, err := Verify(proof, opt); !errors.Is(err, ErrURL) {
		t.Fatalf("expected ErrURL, got %v", err)
	}
}

func TestVerifyURLIgnoresQuery(t *testing.T) {
	proof, _ := mustProof(t, "", "")

	opt := baseOpts()
	opt.URL = testURL + "?foo=bar#frag"

	if _, err := Verify(proof, opt); err != nil {
		t.Fatalf("query/fragment should be ignored: %v", err)
	}
}

// proofFor makes a proof for requestURL with a fresh key.
func proofFor(t *testing.T, requestURL string) string {
	t.Helper()

	key, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	proof, err := GenerateProof(key, testMethod, requestURL, "", "")
	if err != nil {
		t.Fatalf("GenerateProof: %v", err)
	}

	return proof
}

func TestVerifyEscapeHexDigitsIgnoreCase(t *testing.T) {
	for _, tc := range []struct{ name, signed, sent string }{
		{"slash, signed lower", "https://h/a%2fb", "https://h/a%2Fb"},
		{"slash, signed upper", "https://h/a%2Fb", "https://h/a%2fb"},
		{"letter, signed lower", "https://h/%c4%93", "https://h/%C4%93"},
		{"letter, signed upper", "https://h/%C4%93", "https://h/%c4%93"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := baseOpts()
			opt.URL = tc.sent

			if _, err := Verify(proofFor(t, tc.signed), opt); err != nil {
				t.Fatalf("the same escape in another case should verify: %v", err)
			}
		})
	}
}

func TestVerifyEscapeIsNotTheCharacter(t *testing.T) {
	for _, tc := range []struct{ name, signed, sent string }{
		{"letter signed, escape sent", "https://h/A", "https://h/%41"},
		{"escape signed, letter sent", "https://h/%41", "https://h/A"},
		{"bracket signed, escape sent", "https://h/H6(200)", "https://h/H6%28200%29"},
		{"escape signed, bracket sent", "https://h/H6%28200%29", "https://h/H6(200)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt := baseOpts()
			opt.URL = tc.sent

			if _, err := Verify(proofFor(t, tc.signed), opt); !errors.Is(err, ErrURL) {
				t.Fatalf("expected ErrURL, got %v", err)
			}
		})
	}
}

func TestVerifyAnEncodedSlashIsNotASlash(t *testing.T) {
	proof := proofFor(t, "https://h/a%2Fb")

	opt := baseOpts()
	opt.URL = "https://h/a%2Fb"

	if _, err := Verify(proof, opt); err != nil {
		t.Fatalf("a proof made for an encoded slash should verify against it: %v", err)
	}

	opt.URL = "https://h/a/b"

	if _, err := Verify(proof, opt); !errors.Is(err, ErrURL) {
		t.Fatalf("expected ErrURL against a plain slash, got %v", err)
	}
}

func TestVerifyMalformedEscapeInTheRequestAddress(t *testing.T) {
	proof := proofFor(t, "https://h/a")

	for _, sent := range []string{"https://h/a%zz", "https://h/a%2", "https://h/a%"} {
		opt := baseOpts()
		opt.URL = sent

		if _, err := Verify(proof, opt); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%s: expected ErrMalformed, got %v", sent, err)
		}
	}
}

func TestVerifyATHMismatch(t *testing.T) {
	proof, _ := mustProof(t, "real-token", "")

	opt := baseOpts()
	opt.AccessToken = "different-token"

	if _, err := Verify(proof, opt); !errors.Is(err, ErrATH) {
		t.Fatalf("expected ErrATH, got %v", err)
	}
}

func TestVerifyMissingNonce(t *testing.T) {
	proof, _ := mustProof(t, "", "")

	opt := baseOpts()
	opt.RequireNonce = true

	if _, err := Verify(proof, opt); !errors.Is(err, ErrMissingNonce) {
		t.Fatalf("expected ErrMissingNonce, got %v", err)
	}
}

func TestVerifyExpired(t *testing.T) {
	proof, _ := mustProof(t, "", "")

	opt := baseOpts()
	opt.now = func() time.Time { return time.Now().Add(10 * time.Minute) }

	if _, err := Verify(proof, opt); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}

func TestVerifyTamperedSignature(t *testing.T) {
	proof, _ := mustProof(t, "", "")

	// Flip a character in the signature segment.
	tampered := proof[:len(proof)-3] + "AAA"

	if _, err := Verify(tampered, baseOpts()); err == nil {
		t.Fatal("expected verification to fail on tampered signature")
	}
}
