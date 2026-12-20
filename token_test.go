package jwtlens

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestDecodeValidHS256(t *testing.T) {
	token := signHS("HS256", `{"alg":"HS256","typ":"JWT"}`, `{"sub":"alice","exp":1797728400}`, "secret")
	tok, err := Decode(token)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if tok.Raw != token {
		t.Fatalf("Raw = %q, want %q", tok.Raw, token)
	}
	if tok.HeaderPart != b64(`{"alg":"HS256","typ":"JWT"}`) {
		t.Fatalf("HeaderPart = %q", tok.HeaderPart)
	}
	if tok.PayloadPart != b64(`{"sub":"alice","exp":1797728400}`) {
		t.Fatalf("PayloadPart = %q", tok.PayloadPart)
	}
	if tok.SigningInput != tok.HeaderPart+"."+tok.PayloadPart {
		t.Fatalf("SigningInput = %q", tok.SigningInput)
	}
	if tok.Header["alg"] != "HS256" || tok.Header["typ"] != "JWT" {
		t.Fatalf("Header = %#v", tok.Header)
	}
	if tok.Payload["sub"] != "alice" {
		t.Fatalf("Payload = %#v", tok.Payload)
	}
	if len(tok.Signature) != 32 {
		t.Fatalf("len(Signature) = %d, want 32", len(tok.Signature))
	}
	if len(tok.HeaderRaw) == 0 || len(tok.PayloadRaw) == 0 {
		t.Fatalf("raw segments not stored")
	}
	if len(tok.HeaderDuplicateKeys) != 0 || len(tok.PayloadDuplicateKeys) != 0 {
		t.Fatalf("unexpected duplicate keys: %v / %v", tok.HeaderDuplicateKeys, tok.PayloadDuplicateKeys)
	}
}

func TestDecodeTrimsWhitespace(t *testing.T) {
	token := signHS("HS256", `{"alg":"HS256"}`, `{"sub":"alice"}`, testStrongSecret)
	tok, err := Decode("  \n" + token + "\t\n")
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if tok.Raw != token {
		t.Fatalf("Raw = %q, want trimmed token", tok.Raw)
	}
}

func TestDecodeNumberPreservedAsJSONNumber(t *testing.T) {
	token := signHS("HS256", `{"alg":"HS256"}`, `{"exp":1797728400,"ratio":1.5}`, testStrongSecret)
	tok, err := Decode(token)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	n, ok := tok.Payload["exp"].(json.Number)
	if !ok {
		t.Fatalf("exp has type %T, want json.Number", tok.Payload["exp"])
	}
	if n.String() != "1797728400" {
		t.Fatalf("exp = %q", n.String())
	}
	r, ok := tok.Payload["ratio"].(json.Number)
	if !ok || r.String() != "1.5" {
		t.Fatalf("ratio = %#v", tok.Payload["ratio"])
	}
}

func TestDecodeNoneTokenEmptySignature(t *testing.T) {
	token := makeToken(`{"alg":"none","typ":"JWT"}`, `{"sub":"bob"}`, nil)
	tok, err := Decode(token)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if tok.Header["alg"] != "none" {
		t.Fatalf("alg = %v", tok.Header["alg"])
	}
	if tok.SignaturePart != "" || len(tok.Signature) != 0 {
		t.Fatalf("signature not empty: part=%q bytes=%v", tok.SignaturePart, tok.Signature)
	}
	if !strings.HasSuffix(token, ".") {
		t.Fatalf("test token should end with a dot")
	}
}

func TestDecodeErrors(t *testing.T) {
	h := b64(`{"alg":"HS256"}`)
	p := b64(`{"sub":"alice"}`)
	s := b64(`sig`)
	padded := base64.URLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	if !strings.Contains(padded, "=") {
		t.Fatalf("test setup: padded header %q has no padding", padded)
	}
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"empty", "", "want 3 dot-separated parts"},
		{"one part", "abcdef", "want 3 dot-separated parts"},
		{"two parts", "a.b", "want 3 dot-separated parts"},
		{"four parts", "a.b.c.d", "want 3 dot-separated parts"},
		{"empty header", ".e30.", "header segment is empty"},
		{"empty payload", "e30..", "payload segment is empty"},
		{"header bad base64", "!!!." + p + ".", "header is not valid base64url"},
		{"payload bad base64", h + ".!!!.", "payload is not valid base64url"},
		{"signature bad base64", h + "." + p + ".!!!", "signature is not valid base64url"},
		{"header padded base64", padded + "." + p + "." + s, "header is not valid base64url"},
		{"header non-canonical base64", "AB." + p + "." + s, "header is not valid base64url"},
		{"header not json", b64("not json") + "." + p + "." + s, "header is not valid JSON"},
		{"header broken json", b64(`{"alg":`) + "." + p + "." + s, "header is not valid JSON"},
		{"header trailing data", b64(`{"alg":"HS256"} extra`) + "." + p + "." + s, "header is not valid JSON"},
		{"header array", b64(`[1,2]`) + "." + p + "." + s, "header must be a JSON object"},
		{"header null", b64(`null`) + "." + p + "." + s, "header must be a JSON object"},
		{"header string", b64(`"hs256"`) + "." + p + "." + s, "header must be a JSON object"},
		{"payload not json", h + "." + b64("nope") + "." + s, "payload is not valid JSON"},
		{"payload array", h + "." + b64(`[1]`) + "." + s, "payload must be a JSON object"},
		{"payload null", h + "." + b64(`null`) + "." + s, "payload must be a JSON object"},
		{"payload number", h + "." + b64(`42`) + "." + s, "payload must be a JSON object"},
		{"payload trailing data", h + "." + b64(`{"a":1}{"b":2}`) + "." + s, "payload is not valid JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := Decode(tc.raw)
			if err == nil {
				t.Fatalf("Decode(%q) succeeded, want error containing %q", tc.raw, tc.want)
			}
			if tok != nil {
				t.Fatalf("Decode(%q) returned a token with an error", tc.raw)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Decode(%q) error = %q, want it to contain %q", tc.raw, err, tc.want)
			}
		})
	}
}

func TestDecodeDuplicateKeysHeader(t *testing.T) {
	header := `{"alg":"HS256","alg":"none","typ":"JWT"}`
	token := makeToken(header, `{"sub":"alice"}`, nil)
	tok, err := Decode(token)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(tok.HeaderDuplicateKeys) != 1 || tok.HeaderDuplicateKeys[0] != "alg" {
		t.Fatalf("HeaderDuplicateKeys = %v, want [alg]", tok.HeaderDuplicateKeys)
	}
	if len(tok.PayloadDuplicateKeys) != 0 {
		t.Fatalf("PayloadDuplicateKeys = %v, want none", tok.PayloadDuplicateKeys)
	}
}

func TestDecodeDuplicateKeysPayloadSorted(t *testing.T) {
	payload := `{"sub":"alice","role":"user","role":"admin","sub":"bob"}`
	tok, err := Decode(makeToken(`{"alg":"HS256"}`, payload, nil))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := []string{"role", "sub"}
	if len(tok.PayloadDuplicateKeys) != 2 || tok.PayloadDuplicateKeys[0] != want[0] || tok.PayloadDuplicateKeys[1] != want[1] {
		t.Fatalf("PayloadDuplicateKeys = %v, want %v", tok.PayloadDuplicateKeys, want)
	}
}

func TestDecodeDuplicateKeysNestedAndInArrays(t *testing.T) {
	payload := `{"user":{"role":"a","role":"b"},"items":[{"k":1,"k":2},{"x":1}]}`
	tok, err := Decode(makeToken(`{"alg":"HS256"}`, payload, nil))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := []string{"items[0].k", "user.role"}
	if len(tok.PayloadDuplicateKeys) != len(want) {
		t.Fatalf("PayloadDuplicateKeys = %v, want %v", tok.PayloadDuplicateKeys, want)
	}
	for i := range want {
		if tok.PayloadDuplicateKeys[i] != want[i] {
			t.Fatalf("PayloadDuplicateKeys = %v, want %v", tok.PayloadDuplicateKeys, want)
		}
	}
}

func TestDecodeDuplicateKeysHeaderNested(t *testing.T) {
	header := `{"alg":"HS256","nested":{"a":1,"a":2},"kid":"k1","kid":"k2"}`
	tok, err := Decode(makeToken(header, `{}`, nil))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	want := []string{"kid", "nested.a"}
	if len(tok.HeaderDuplicateKeys) != len(want) {
		t.Fatalf("HeaderDuplicateKeys = %v, want %v", tok.HeaderDuplicateKeys, want)
	}
	for i := range want {
		if tok.HeaderDuplicateKeys[i] != want[i] {
			t.Fatalf("HeaderDuplicateKeys = %v, want %v", tok.HeaderDuplicateKeys, want)
		}
	}
}

func TestDecodeDuplicateKeysReportedOnce(t *testing.T) {
	tok, err := Decode(makeToken(`{"alg":"HS256"}`, `{"a":1,"a":2,"a":3}`, nil))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(tok.PayloadDuplicateKeys) != 1 || tok.PayloadDuplicateKeys[0] != "a" {
		t.Fatalf("PayloadDuplicateKeys = %v, want [a]", tok.PayloadDuplicateKeys)
	}
}

func TestDecodeDuplicateKeysNone(t *testing.T) {
	tok, err := Decode(signHS("HS256", `{"alg":"HS256","typ":"JWT"}`, `{"sub":"alice","roles":["a","b"]}`, testStrongSecret))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(tok.HeaderDuplicateKeys) != 0 || len(tok.PayloadDuplicateKeys) != 0 {
		t.Fatalf("duplicates = %v / %v, want none", tok.HeaderDuplicateKeys, tok.PayloadDuplicateKeys)
	}
}

func TestDecodeValidTokenWithUnicodeAndEscapes(t *testing.T) {
	payload := `{"sub":"zoë","note":"line\nbreak \"quote\" \u00e9"}`
	tok, err := Decode(makeToken(`{"alg":"HS256"}`, payload, []byte{1, 2, 3}))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if tok.Payload["sub"] != "zoë" {
		t.Fatalf("sub = %q", tok.Payload["sub"])
	}
	if tok.Payload["note"] != "line\nbreak \"quote\" é" {
		t.Fatalf("note = %q", tok.Payload["note"])
	}
}
