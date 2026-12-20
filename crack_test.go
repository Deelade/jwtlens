package jwtlens

import (
	"fmt"
	"strings"
	"testing"
)

func crackedToken(t *testing.T, alg, secret string) string {
	t.Helper()
	header := fmt.Sprintf(`{"alg":%q,"typ":"JWT"}`, alg)
	return signHS(alg, header, payloadWith(t, nil), secret)
}

func builtinSource() SecretSource {
	return SecretSource{Name: "built-in wordlist", Words: BuiltinSecrets()}
}

func TestCrackHMACBuiltinFirstWord(t *testing.T) {
	tok, err := Decode(crackedToken(t, "HS256", "secret"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	res, err := CrackHMAC(tok, builtinSource())
	if err != nil {
		t.Fatalf("CrackHMAC: %v", err)
	}
	if !res.Found || res.Secret != "secret" || res.Source != "built-in wordlist" || res.Index != 1 || res.Tried != 1 {
		t.Fatalf("result = %+v", res)
	}
}

func TestCrackHMACBuiltinIndices(t *testing.T) {
	for _, word := range []string{"secret", "password", "letmein", "qwerty", "your-512-bit-secret"} {
		t.Run(word, func(t *testing.T) {
			tok, err := Decode(crackedToken(t, "HS256", word))
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			res, err := CrackHMAC(tok, builtinSource())
			if err != nil {
				t.Fatalf("CrackHMAC: %v", err)
			}
			wantIdx := builtinIndex(word)
			if wantIdx < 1 {
				t.Fatalf("test setup: %q not in builtinSecrets", word)
			}
			if !res.Found || res.Secret != word || res.Index != wantIdx || res.Tried != wantIdx {
				t.Fatalf("result = %+v, want index/tried %d", res, wantIdx)
			}
		})
	}
}

func TestCrackHMACHS384(t *testing.T) {
	tok, err := Decode(crackedToken(t, "HS384", "password"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	res, err := CrackHMAC(tok, builtinSource())
	if err != nil {
		t.Fatalf("CrackHMAC: %v", err)
	}
	if !res.Found || res.Secret != "password" || res.Index != builtinIndex("password") {
		t.Fatalf("result = %+v", res)
	}
}

func TestCrackHMACHS512(t *testing.T) {
	tok, err := Decode(crackedToken(t, "HS512", "qwerty"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	res, err := CrackHMAC(tok, builtinSource())
	if err != nil {
		t.Fatalf("CrackHMAC: %v", err)
	}
	if !res.Found || res.Secret != "qwerty" || res.Index != builtinIndex("qwerty") {
		t.Fatalf("result = %+v", res)
	}
}

func TestCrackHMACNotFound(t *testing.T) {
	tok, err := Decode(crackedToken(t, "HS256", "S3cure-Not-In-Any-List-9f2a"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	res, err := CrackHMAC(tok, builtinSource())
	if err != nil {
		t.Fatalf("CrackHMAC: %v", err)
	}
	if res.Found {
		t.Fatalf("unexpected match: %+v", res)
	}
	if res.Tried != len(BuiltinSecrets()) {
		t.Fatalf("Tried = %d, want %d", res.Tried, len(BuiltinSecrets()))
	}
	if res.Secret != "" || res.Source != "" || res.Index != 0 {
		t.Fatalf("not-found result has fields set: %+v", res)
	}
}

func TestCrackHMACSourceOrderAndTried(t *testing.T) {
	sources := []SecretSource{
		{Name: "first", Words: []string{"a", "b"}},
		{Name: "second", Words: []string{"c", "b"}},
	}
	t.Run("match in first source", func(t *testing.T) {
		tok, err := Decode(crackedToken(t, "HS256", "b"))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		res, err := CrackHMAC(tok, sources...)
		if err != nil {
			t.Fatalf("CrackHMAC: %v", err)
		}
		if !res.Found || res.Source != "first" || res.Index != 2 || res.Tried != 2 || res.Secret != "b" {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("match in second source", func(t *testing.T) {
		tok, err := Decode(crackedToken(t, "HS256", "c"))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		res, err := CrackHMAC(tok, sources...)
		if err != nil {
			t.Fatalf("CrackHMAC: %v", err)
		}
		if !res.Found || res.Source != "second" || res.Index != 1 || res.Tried != 3 || res.Secret != "c" {
			t.Fatalf("result = %+v", res)
		}
	})
	t.Run("no match counts every candidate", func(t *testing.T) {
		tok, err := Decode(crackedToken(t, "HS256", "z"))
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		res, err := CrackHMAC(tok, sources...)
		if err != nil {
			t.Fatalf("CrackHMAC: %v", err)
		}
		if res.Found || res.Tried != 4 {
			t.Fatalf("result = %+v, want Tried 4", res)
		}
	})
}

func TestCrackHMACEmptySources(t *testing.T) {
	tok, err := Decode(crackedToken(t, "HS256", "secret"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	res, err := CrackHMAC(tok)
	if err != nil {
		t.Fatalf("CrackHMAC: %v", err)
	}
	if res.Found || res.Tried != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestCrackHMACUsesTheAlgorithmHash(t *testing.T) {
	// Header claims HS512, but the signature is HMAC-SHA256(secret): the
	// word "secret" must not match because the wrong hash is used for HS512.
	h := b64(`{"alg":"HS512"}`)
	p := b64(`{"sub":"alice"}`)
	hs256 := signHS("HS256", `{"alg":"HS512"}`, `{"sub":"alice"}`, "secret")
	sigPart := strings.Split(hs256, ".")[2]
	tok, err := Decode(h + "." + p + "." + sigPart)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	res, err := CrackHMAC(tok, SecretSource{Name: "short", Words: []string{"secret", "other"}})
	if err != nil {
		t.Fatalf("CrackHMAC: %v", err)
	}
	if res.Found || res.Tried != 2 {
		t.Fatalf("result = %+v, want no match", res)
	}
}

func TestCrackHMACEmptySignatureNotFound(t *testing.T) {
	tok, err := Decode(makeToken(`{"alg":"HS256"}`, payloadWith(t, nil), nil))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	res, err := CrackHMAC(tok, builtinSource())
	if err != nil {
		t.Fatalf("CrackHMAC: %v", err)
	}
	if res.Found || res.Tried != len(BuiltinSecrets()) {
		t.Fatalf("result = %+v", res)
	}
}

func TestCrackHMACNonHMACErrors(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   string
	}{
		{"RS256", `{"alg":"RS256"}`, "not an HMAC algorithm"},
		{"ES256", `{"alg":"ES256"}`, "not an HMAC algorithm"},
		{"none", `{"alg":"none"}`, "not an HMAC algorithm"},
		{"alg not a string", `{"alg":123}`, "token has no HMAC algorithm"},
		{"missing alg", `{"typ":"JWT"}`, "token has no HMAC algorithm"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := Decode(makeToken(tc.header, payloadWith(t, nil), []byte{1, 2, 3}))
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			res, err := CrackHMAC(tok, builtinSource())
			if err == nil {
				t.Fatalf("CrackHMAC succeeded: %+v", res)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
	t.Run("nil token", func(t *testing.T) {
		if _, err := CrackHMAC(nil); err == nil || !strings.Contains(err.Error(), "nil token") {
			t.Fatalf("error = %v, want nil token", err)
		}
	})
}

func TestBuiltinSecretsProperties(t *testing.T) {
	words := BuiltinSecrets()
	if len(words) < 100 {
		t.Fatalf("built-in wordlist has %d words, want at least 100", len(words))
	}
	seen := make(map[string]bool, len(words))
	for _, w := range words {
		if w == "" {
			t.Fatalf("built-in wordlist has an empty entry")
		}
		if seen[w] {
			t.Fatalf("built-in wordlist has duplicate entry %q", w)
		}
		seen[w] = true
	}
	if words[0] != "secret" {
		t.Fatalf("first built-in word = %q, want secret", words[0])
	}
}

func TestBuiltinSecretsReturnsCopy(t *testing.T) {
	words := BuiltinSecrets()
	words[0] = "mutated"
	again := BuiltinSecrets()
	if again[0] != "secret" {
		t.Fatalf("BuiltinSecrets() exposes the internal slice: first word = %q", again[0])
	}
}
