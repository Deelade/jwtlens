package jwtlens

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

// testStrongSecret is not in the built-in wordlist.
const testStrongSecret = "jwtlens-test-strong-secret-0123456789abcdef"

func b64(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

// makeToken builds a compact JWT from raw header and payload JSON and raw
// signature bytes.
func makeToken(headerJSON, payloadJSON string, sig []byte) string {
	return b64(headerJSON) + "." + b64(payloadJSON) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// signHS builds a compact JWT signed with HMAC using the hash for alg
// (HS256, HS384 or HS512; anything else uses SHA-256).
func signHS(alg, headerJSON, payloadJSON, secret string) string {
	h := b64(headerJSON)
	p := b64(payloadJSON)
	var fn func() hash.Hash
	switch alg {
	case "HS384":
		fn = sha512.New384
	case "HS512":
		fn = sha512.New
	default:
		fn = sha256.New
	}
	mac := hmac.New(fn, []byte(secret))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// payloadWith returns payload JSON with the default valid claims from
// testNow, changed by extra. A nil value removes the claim.
func payloadWith(t *testing.T, extra map[string]any) string {
	t.Helper()
	m := map[string]any{
		"sub": "alice",
		"iat": testNow.Add(-time.Minute).Unix(),
		"nbf": testNow.Add(-time.Minute).Unix(),
		"exp": testNow.Add(time.Hour).Unix(),
	}
	for k, v := range extra {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return string(b)
}

// strongToken returns a payload-clean HS256 token signed with a strong
// secret, with extra payload claims.
func strongToken(t *testing.T, extra map[string]any) string {
	t.Helper()
	return signHS("HS256", `{"alg":"HS256","typ":"JWT"}`, payloadWith(t, extra), testStrongSecret)
}

func analyzeToken(t *testing.T, token string, opts Options) *Analysis {
	t.Helper()
	if opts.Now.IsZero() {
		opts.Now = testNow
	}
	a, err := Analyze(token, opts)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	return a
}

func findingByID(a *Analysis, id string) *Finding {
	for i := range a.Findings {
		if a.Findings[i].ID == id {
			return &a.Findings[i]
		}
	}
	return nil
}

func findingIDs(a *Analysis) []string {
	out := make([]string, len(a.Findings))
	for i, f := range a.Findings {
		out[i] = f.ID
	}
	return out
}

// requireOnly fails unless the analysis has exactly the findings in ids
// (in any order).
func requireOnly(t *testing.T, a *Analysis, ids ...string) {
	t.Helper()
	got := findingIDs(a)
	sort.Strings(got)
	want := slices.Clone(ids)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		var details []string
		for _, f := range a.Findings {
			details = append(details, fmt.Sprintf("%s %s: %s", f.ID, f.Name, f.Detail))
		}
		t.Fatalf("findings = %v, want only %v\n%s", got, want, strings.Join(details, "\n"))
	}
}

// requireFinding fails unless the analysis has a finding with the given rule
// ID whose detail contains detailPart.
func requireFinding(t *testing.T, a *Analysis, id, detailPart string) *Finding {
	t.Helper()
	f := findingByID(a, id)
	if f == nil {
		t.Fatalf("finding %s not found; got %v", id, findingIDs(a))
	}
	if detailPart != "" && !strings.Contains(f.Detail, detailPart) {
		t.Fatalf("%s detail = %q, want it to contain %q", id, f.Detail, detailPart)
	}
	return f
}

func builtinIndex(word string) int {
	for i, w := range builtinSecrets {
		if w == word {
			return i + 1
		}
	}
	return -1
}
