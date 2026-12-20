package jwtlens

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestRuleAlgNone(t *testing.T) {
	t.Run("none with valid claims", func(t *testing.T) {
		token := makeToken(`{"alg":"none","typ":"JWT"}`, payloadWith(t, nil), nil)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-001")
		f := requireFinding(t, a, "JWT-001", `Header alg is "none": the token is unsigned`)
		if f.Severity != SeverityCritical || f.Name != "alg-none" {
			t.Fatalf("finding = %+v", f)
		}
	})
	for _, alg := range []string{"None", "NONE", "nOnE"} {
		t.Run("case variant "+alg, func(t *testing.T) {
			token := makeToken(fmt.Sprintf(`{"alg":%q}`, alg), payloadWith(t, nil), nil)
			a := analyzeToken(t, token, Options{})
			requireOnly(t, a, "JWT-001")
			requireFinding(t, a, "JWT-001", fmt.Sprintf(`Header alg is %q`, alg))
		})
	}
	t.Run("signed algorithm does not fire", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		if findingByID(a, "JWT-001") != nil {
			t.Fatalf("JWT-001 fired for HS256")
		}
	})
	t.Run("missing alg does not fire alg-none", func(t *testing.T) {
		token := makeToken(`{"typ":"JWT"}`, payloadWith(t, nil), []byte{1, 2, 3})
		a := analyzeToken(t, token, Options{})
		if findingByID(a, "JWT-001") != nil {
			t.Fatalf("JWT-001 fired without alg")
		}
		requireFinding(t, a, "JWT-015", "")
	})
}

func TestRuleWeakHMACSecret(t *testing.T) {
	cases := []struct {
		alg    string
		secret string
	}{
		{"HS256", "secret"},
		{"HS256", "letmein"},
		{"HS384", "password"},
		{"HS512", "qwerty"},
	}
	for _, tc := range cases {
		t.Run(tc.alg+" "+tc.secret, func(t *testing.T) {
			header := fmt.Sprintf(`{"alg":%q,"typ":"JWT"}`, tc.alg)
			token := signHS(tc.alg, header, payloadWith(t, nil), tc.secret)
			a := analyzeToken(t, token, Options{})
			requireOnly(t, a, "JWT-002")
			idx := builtinIndex(tc.secret)
			want := fmt.Sprintf("HMAC secret %q matches the signature (built-in wordlist, candidate #%d).", tc.secret, idx)
			requireFinding(t, a, "JWT-002", want)
		})
	}
	t.Run("strong secret has no finding", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
	t.Run("secret with extra suffix does not match", func(t *testing.T) {
		token := signHS("HS256", `{"alg":"HS256"}`, payloadWith(t, nil), "secret ")
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a)
	})
	t.Run("non-HMAC algorithm is skipped", func(t *testing.T) {
		token := makeToken(`{"alg":"RS256"}`, payloadWith(t, nil), []byte{1, 2, 3, 4})
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a)
	})
	t.Run("empty signature is skipped", func(t *testing.T) {
		token := makeToken(`{"alg":"HS256"}`, payloadWith(t, nil), nil)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-016")
		if findingByID(a, "JWT-002") != nil {
			t.Fatalf("JWT-002 fired for an empty signature")
		}
	})
	t.Run("extra secrets are checked before builtin", func(t *testing.T) {
		token := signHS("HS256", `{"alg":"HS256"}`, payloadWith(t, nil), "custom-weak-1")
		a := analyzeToken(t, token, Options{ExtraSecrets: []string{"alpha", "custom-weak-1"}})
		requireOnly(t, a, "JWT-002")
		requireFinding(t, a, "JWT-002", `HMAC secret "custom-weak-1" matches the signature (wordlist, candidate #2).`)
	})
	t.Run("extra secrets win over builtin for the same word", func(t *testing.T) {
		token := signHS("HS256", `{"alg":"HS256"}`, payloadWith(t, nil), "secret")
		a := analyzeToken(t, token, Options{ExtraSecrets: []string{"secret"}})
		requireOnly(t, a, "JWT-002")
		requireFinding(t, a, "JWT-002", `(wordlist, candidate #1)`)
	})
	t.Run("builtin still used when extra secrets miss", func(t *testing.T) {
		token := signHS("HS256", `{"alg":"HS256"}`, payloadWith(t, nil), "qwerty")
		a := analyzeToken(t, token, Options{ExtraSecrets: []string{"nothing", "useful"}})
		requireOnly(t, a, "JWT-002")
		requireFinding(t, a, "JWT-002", fmt.Sprintf(`(built-in wordlist, candidate #%d)`, builtinIndex("qwerty")))
	})
}

func TestRuleMissingExp(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"exp": nil}), Options{})
		requireOnly(t, a, "JWT-003")
		f := requireFinding(t, a, "JWT-003", `Token has no "exp" (expiration) claim and never expires.`)
		if f.Severity != SeverityMedium {
			t.Fatalf("severity = %s", f.Severity)
		}
	})
	t.Run("null counts as missing", func(t *testing.T) {
		payload := `{"sub":"alice","iat":1797724740,"nbf":1797724740,"exp":null}`
		token := signHS("HS256", `{"alg":"HS256"}`, payload, testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-003")
	})
	t.Run("not a number", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"exp": "never"}), Options{})
		requireOnly(t, a, "JWT-003")
		requireFinding(t, a, "JWT-003", `"exp" claim is not a number (got string).`)
		if findingByID(a, "JWT-004") != nil || findingByID(a, "JWT-005") != nil {
			t.Fatalf("date rules fired for a non-numeric exp")
		}
	})
	t.Run("valid exp has no finding", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
}

func TestRuleTokenExpired(t *testing.T) {
	exp := testNow.Add(-time.Hour).Unix()
	nbf := testNow.Add(-2 * time.Hour).Unix()
	a := analyzeToken(t, strongToken(t, map[string]any{"exp": exp, "nbf": nbf}), Options{})
	requireOnly(t, a, "JWT-004")
	f := requireFinding(t, a, "JWT-004", "exp is 2026-12-19T23:00:00Z, 1h0m0s before now.")
	if f.Severity != SeverityHigh || f.Name != "token-expired" {
		t.Fatalf("finding = %+v", f)
	}
}

func TestRuleTokenExpiredBoundaries(t *testing.T) {
	t.Run("exp equal to now is expired", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"exp": testNow.Unix()}), Options{})
		requireOnly(t, a, "JWT-004")
		requireFinding(t, a, "JWT-004", "0s before now")
	})
	t.Run("exp one second after now is valid", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"exp": testNow.Add(time.Second).Unix()}), Options{})
		requireOnly(t, a)
	})
	t.Run("fractional exp", func(t *testing.T) {
		payload := fmt.Sprintf(`{"sub":"alice","iat":%d,"nbf":%d,"exp":1797724799.5}`, testNow.Unix()-60, testNow.Unix()-60)
		token := signHS("HS256", `{"alg":"HS256"}`, payload, testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-004")
		requireFinding(t, a, "JWT-004", "500ms before now")
	})
}

func TestRuleExpTooFar(t *testing.T) {
	exp := testNow.Add(400 * 24 * time.Hour)
	a := analyzeToken(t, strongToken(t, map[string]any{"exp": exp.Unix()}), Options{})
	requireOnly(t, a, "JWT-005")
	want := fmt.Sprintf("exp is %s, 400.0 days after now (limit is 365 days).", exp.Format(time.RFC3339))
	f := requireFinding(t, a, "JWT-005", want)
	if f.Severity != SeverityMedium {
		t.Fatalf("severity = %s", f.Severity)
	}
}

func TestRuleExpTooFarBoundaries(t *testing.T) {
	t.Run("exactly 365 days is allowed", func(t *testing.T) {
		exp := testNow.Add(MaxTokenLifetime)
		a := analyzeToken(t, strongToken(t, map[string]any{"exp": exp.Unix()}), Options{})
		requireOnly(t, a)
	})
	t.Run("365 days plus one second fires", func(t *testing.T) {
		exp := testNow.Add(MaxTokenLifetime + time.Second)
		a := analyzeToken(t, strongToken(t, map[string]any{"exp": exp.Unix()}), Options{})
		requireOnly(t, a, "JWT-005")
		requireFinding(t, a, "JWT-005", "limit is 365 days")
	})
	t.Run("expired token does not fire exp-too-far", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"exp": testNow.Add(-time.Hour).Unix()}), Options{})
		if findingByID(a, "JWT-005") != nil {
			t.Fatalf("JWT-005 fired for an expired token")
		}
	})
}

func TestRuleNbfInFuture(t *testing.T) {
	nbf := testNow.Add(2 * time.Hour)
	a := analyzeToken(t, strongToken(t, map[string]any{"nbf": nbf.Unix(), "exp": nbf.Add(time.Hour).Unix()}), Options{})
	requireOnly(t, a, "JWT-006")
	want := fmt.Sprintf("nbf is %s, valid in 2h0m0s.", nbf.Format(time.RFC3339))
	f := requireFinding(t, a, "JWT-006", want)
	if f.Severity != SeverityMedium {
		t.Fatalf("severity = %s", f.Severity)
	}
}

func TestRuleNbfInFutureBoundaries(t *testing.T) {
	t.Run("nbf equal to now is valid", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"nbf": testNow.Unix()}), Options{})
		requireOnly(t, a)
	})
	t.Run("nbf in the past is valid", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"nbf": testNow.Add(-time.Second).Unix()}), Options{})
		requireOnly(t, a)
	})
	t.Run("invalid nbf is reported by missing-nbf only", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"nbf": "soon"}), Options{})
		requireOnly(t, a, "JWT-008")
		requireFinding(t, a, "JWT-008", `"nbf" claim is not a number (got string).`)
		if findingByID(a, "JWT-006") != nil {
			t.Fatalf("JWT-006 fired for a non-numeric nbf")
		}
	})
}

func TestRuleMissingIat(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"iat": nil}), Options{})
		requireOnly(t, a, "JWT-007")
		f := requireFinding(t, a, "JWT-007", `Token has no "iat" (issued at) claim.`)
		if f.Severity != SeverityLow {
			t.Fatalf("severity = %s", f.Severity)
		}
	})
	t.Run("not a number", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"iat": "yesterday"}), Options{})
		requireOnly(t, a, "JWT-007")
		requireFinding(t, a, "JWT-007", `"iat" claim is not a number (got string).`)
	})
	t.Run("null counts as missing", func(t *testing.T) {
		payload := `{"sub":"alice","iat":null,"nbf":1797724740,"exp":1797728400}`
		token := signHS("HS256", `{"alg":"HS256"}`, payload, testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-007")
	})
	t.Run("present has no finding", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
}

func TestRuleMissingNbf(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"nbf": nil}), Options{})
		requireOnly(t, a, "JWT-008")
		f := requireFinding(t, a, "JWT-008", `Token has no "nbf" (not before) claim.`)
		if f.Severity != SeverityLow {
			t.Fatalf("severity = %s", f.Severity)
		}
	})
	t.Run("not a number", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"nbf": true}), Options{})
		requireOnly(t, a, "JWT-008")
		requireFinding(t, a, "JWT-008", `"nbf" claim is not a number (got boolean).`)
	})
	t.Run("present has no finding", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
}

func TestRuleKidInjection(t *testing.T) {
	cases := []struct {
		name    string
		kidJSON string
		want    string // empty: no finding expected
	}{
		{"traversal", `"../../etc/passwd"`, `path traversal ("..")`},
		{"traversal and backslash", `"..\\..\\windows\\system32"`, `path traversal (".."), backslash`},
		{"backslash only", `"keys\\private.pem"`, `backslash`},
		{"absolute path", `"/etc/passwd"`, `absolute path`},
		{"semicolon", `"keys;rm -rf /"`, `shell metacharacter ";"`},
		{"single quote", `"key'name"`, `shell metacharacter "'"`},
		{"double quote", `"key\"name"`, `shell metacharacter "\""`},
		{"pipe", `"key|cat"`, `shell metacharacter "|"`},
		{"dollar", `"key$(id)"`, `shell metacharacter "$"`},
		{"backtick", "\"key`id`\"", "shell metacharacter \"`\""},
		{"less than", `"a<b"`, `shell metacharacter "<"`},
		{"greater than", `"a>b"`, `shell metacharacter ">"`},
		{"ampersand", `"a&b"`, `shell metacharacter "&"`},
		{"newline", `"line\nbreak"`, `shell metacharacter "\n"`},
		{"carriage return", `"carriage\rreturn"`, `shell metacharacter "\r"`},
		{"nul byte", `"bad\u0000byte"`, `NUL byte`},
		{"number", `42`, `Header "kid" is not a string (got number).`},
		{"object", `{"a":1}`, `Header "kid" is not a string (got object).`},
		{"safe date key", `"2026-12-key-01"`, ""},
		{"safe nested path", `"tenant/123/key"`, ""},
		{"safe dots in name", `"key.v2"`, ""},
		{"empty", `""`, ""},
		{"null", `null`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			header := fmt.Sprintf(`{"alg":"HS256","typ":"JWT","kid":%s}`, tc.kidJSON)
			token := signHS("HS256", header, payloadWith(t, nil), testStrongSecret)
			a := analyzeToken(t, token, Options{})
			if tc.want == "" {
				requireOnly(t, a)
				return
			}
			requireOnly(t, a, "JWT-009")
			requireFinding(t, a, "JWT-009", tc.want)
		})
	}
	t.Run("missing kid has no finding", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
	t.Run("full detail", func(t *testing.T) {
		header := `{"alg":"HS256","kid":"../../../../dev/null"}`
		token := signHS("HS256", header, payloadWith(t, nil), testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-009")
		f := requireFinding(t, a, "JWT-009", "")
		want := `kid "../../../../dev/null" contains path traversal ("..").`
		if f.Detail != want {
			t.Fatalf("detail = %q, want %q", f.Detail, want)
		}
	})
}

func TestRuleKeyInjectionHeader(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   string // empty: no finding expected
	}{
		{
			"jku",
			`{"alg":"RS256","jku":"https://keys.example/jwks.json"}`,
			`"jku"="https://keys.example/jwks.json"`,
		},
		{
			"x5u",
			`{"alg":"RS256","x5u":"https://keys.example/cert.pem"}`,
			`"x5u"="https://keys.example/cert.pem"`,
		},
		{
			"jwk",
			`{"alg":"RS256","jwk":{"kty":"oct","k":"c2VjcmV0"}}`,
			`"jwk"={"k":"c2VjcmV0","kty":"oct"}`,
		},
		{
			"empty jku string is still flagged",
			`{"alg":"RS256","jku":""}`,
			`"jku"=""`,
		},
		{
			"null jku is ignored",
			`{"alg":"RS256","jku":null}`,
			"",
		},
		{
			"no key headers",
			`{"alg":"RS256","kid":"key-1"}`,
			"",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := makeToken(tc.header, payloadWith(t, nil), []byte{1, 2, 3})
			a := analyzeToken(t, token, Options{})
			if tc.want == "" {
				requireOnly(t, a)
				return
			}
			requireOnly(t, a, "JWT-010")
			f := requireFinding(t, a, "JWT-010", tc.want)
			if !strings.Contains(f.Detail, "attacker-controlled key") {
				t.Fatalf("detail = %q", f.Detail)
			}
			if f.Severity != SeverityHigh {
				t.Fatalf("severity = %s", f.Severity)
			}
		})
	}
	t.Run("multiple key headers keep a fixed order", func(t *testing.T) {
		header := `{"alg":"RS256","jku":"https://k.example/jwks.json","x5u":"https://k.example/cert.pem","jwk":{"kty":"oct","k":"c2VjcmV0"}}`
		token := makeToken(header, payloadWith(t, nil), []byte{1, 2, 3})
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-010")
		f := requireFinding(t, a, "JWT-010", "")
		want := `Header contains key reference(s) "jku"="https://k.example/jwks.json", "x5u"="https://k.example/cert.pem", "jwk"={"k":"c2VjcmV0","kty":"oct"}; a verifier that follows them may trust an attacker-controlled key.`
		if f.Detail != want {
			t.Fatalf("detail = %q, want %q", f.Detail, want)
		}
	})
}

func TestRuleSensitiveClaims(t *testing.T) {
	cases := []struct {
		name  string
		extra map[string]any
		want  string // empty: no finding expected
	}{
		{"password", map[string]any{"password": "hunter2"}, "password"},
		{"email", map[string]any{"email": "alice@example.test"}, "email"},
		{"api_key", map[string]any{"api_key": "k-123"}, "api_key"},
		{"apiKey camel case", map[string]any{"apiKey": "k-123"}, "apiKey"},
		{"client_secret", map[string]any{"client_secret": "s"}, "client_secret"},
		{"user_password", map[string]any{"user_password": "p"}, "user_password"},
		{"ssn", map[string]any{"ssn": "123-45-6789"}, "ssn"},
		{"credit_card", map[string]any{"credit_card": "4111111111111111"}, "credit_card"},
		{"upper case key", map[string]any{"SECRET": "x"}, "SECRET"},
		{"pwd", map[string]any{"pwd": "x"}, "pwd"},
		{"private_key", map[string]any{"private_key": "x"}, "private_key"},
		{"access_token is not flagged", map[string]any{"access_token": "x"}, ""},
		{"sub only", map[string]any{"sub": "alice"}, ""},
		{"nested is not flagged", map[string]any{"user": map[string]any{"email": "x@y.z"}}, ""},
		{"multiple sorted", map[string]any{"password": "p", "email": "e", "sub": "z"}, "email, password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			extra := map[string]any{}
			for k, v := range tc.extra {
				extra[k] = v
			}
			if _, ok := extra["sub"]; !ok {
				extra["sub"] = "alice"
			}
			a := analyzeToken(t, strongToken(t, extra), Options{})
			if tc.want == "" {
				requireOnly(t, a)
				return
			}
			requireOnly(t, a, "JWT-011")
			f := requireFinding(t, a, "JWT-011", fmt.Sprintf("Payload has sensitive claim(s): %s.", tc.want))
			if f.Severity != SeverityHigh {
				t.Fatalf("severity = %s", f.Severity)
			}
		})
	}
}

func TestRuleBroadScope(t *testing.T) {
	cases := []struct {
		name  string
		extra map[string]any
		want  string // empty: no finding expected
	}{
		{"scope admin", map[string]any{"scope": "read write admin"}, `Broad grants found: scope="admin".`},
		{"scope star", map[string]any{"scope": "*"}, `Broad grants found: scope="*".`},
		{"scope read colon star", map[string]any{"scope": "read:*"}, `Broad grants found: scope="read:*".`},
		{"scope read write only", map[string]any{"scope": "read write"}, ""},
		{"scope reader is not admin", map[string]any{"scope": "reader"}, ""},
		{"scp array star", map[string]any{"scp": []any{"read", "*"}}, `Broad grants found: scp="*".`},
		{"scp string admin", map[string]any{"scp": "admin"}, `Broad grants found: scp="admin".`},
		{"roles array admin", map[string]any{"roles": []any{"user", "admin"}}, `Broad grants found: roles="admin".`},
		{"role administrator", map[string]any{"role": "administrator"}, `Broad grants found: role="administrator".`},
		{"role superuser", map[string]any{"role": "superuser"}, `Broad grants found: role="superuser".`},
		{"role root", map[string]any{"role": "root"}, `Broad grants found: role="root".`},
		{"role root upper case", map[string]any{"role": "ROOT"}, `Broad grants found: role="ROOT".`},
		{"groups admins is not admin", map[string]any{"groups": "devs admins"}, ""},
		{"groups array admin", map[string]any{"groups": []any{"devs", "admin"}}, `Broad grants found: groups="admin".`},
		{"permissions plain", map[string]any{"permissions": []any{"read", "write"}}, ""},
		{"perms wildcard", map[string]any{"perms": "deploy:*"}, `Broad grants found: perms="deploy:*".`},
		{"number is ignored", map[string]any{"scope": 42}, ""},
		{"duplicate tokens collapse", map[string]any{"scope": "admin admin"}, `Broad grants found: scope="admin".`},
		{"several claims in order", map[string]any{"scope": "admin", "roles": []any{"*"}}, `Broad grants found: scope="admin", roles="*".`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := analyzeToken(t, strongToken(t, tc.extra), Options{})
			if tc.want == "" {
				requireOnly(t, a)
				return
			}
			requireOnly(t, a, "JWT-012")
			f := requireFinding(t, a, "JWT-012", tc.want)
			if f.Severity != SeverityHigh {
				t.Fatalf("severity = %s", f.Severity)
			}
		})
	}
}

func TestRuleDuplicateJSONKey(t *testing.T) {
	t.Run("header duplicate", func(t *testing.T) {
		header := `{"alg":"HS256","typ":"JWT","typ":"at+jwt"}`
		token := signHS("HS256", header, payloadWith(t, nil), testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-013")
		f := requireFinding(t, a, "JWT-013", `Duplicate JSON keys found: header.typ; different parsers may read different values.`)
		if f.Severity != SeverityMedium {
			t.Fatalf("severity = %s", f.Severity)
		}
	})
	t.Run("payload duplicate", func(t *testing.T) {
		payload := fmt.Sprintf(`{"sub":"alice","sub":"bob","iat":%d,"nbf":%d,"exp":%d}`, testNow.Unix()-60, testNow.Unix()-60, testNow.Add(time.Hour).Unix())
		token := signHS("HS256", `{"alg":"HS256"}`, payload, testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-013")
		requireFinding(t, a, "JWT-013", `Duplicate JSON keys found: payload.sub;`)
	})
	t.Run("header and payload sorted", func(t *testing.T) {
		header := `{"alg":"HS256","typ":"JWT","typ":"JWT"}`
		payload := fmt.Sprintf(`{"sub":"a","sub":"b","iat":%d,"nbf":%d,"exp":%d}`, testNow.Unix()-60, testNow.Unix()-60, testNow.Add(time.Hour).Unix())
		token := signHS("HS256", header, payload, testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-013")
		requireFinding(t, a, "JWT-013", `Duplicate JSON keys found: header.typ, payload.sub;`)
	})
	t.Run("nested duplicate path", func(t *testing.T) {
		extra := map[string]any{"user": map[string]any{"role": "a"}}
		payload := strings.TrimSuffix(payloadWith(t, extra), "}")
		payload += `,"nested":{"k":1,"k":2}}`
		token := signHS("HS256", `{"alg":"HS256"}`, payload, testStrongSecret)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-013")
		requireFinding(t, a, "JWT-013", `payload.nested.k`)
	})
	t.Run("no duplicate", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
}

func TestRuleUnsupportedCrit(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   string // empty: no finding expected
	}{
		{
			"understood-looking extension is still unsupported",
			`{"alg":"HS256","crit":["b64"],"b64":false}`,
			`"crit" requires unsupported extension(s): "b64".`,
		},
		{
			"crit lists a header that is not defined",
			`{"alg":"HS256","crit":["exp"]}`,
			`"crit" lists header(s) that are not defined: "exp".`,
		},
		{
			"duplicate crit entries collapse",
			`{"alg":"HS256","crit":["b64","b64"],"b64":true}`,
			`"crit" requires unsupported extension(s): "b64".`,
		},
		{
			"missing and unknown entries",
			`{"alg":"HS256","crit":["b64","x"],"b64":true}`,
			`"crit" lists header(s) that are not defined: "x"; "crit" requires unsupported extension(s): "b64".`,
		},
		{
			"string instead of array",
			`{"alg":"HS256","crit":"b64","b64":true}`,
			`"crit" header is malformed: want a non-empty array of strings.`,
		},
		{
			"empty array",
			`{"alg":"HS256","crit":[]}`,
			`"crit" header is malformed: want a non-empty array of strings.`,
		},
		{
			"non-string element",
			`{"alg":"HS256","crit":["b64",5],"b64":true}`,
			`"crit" header is malformed: want a non-empty array of strings.`,
		},
		{
			"empty string element",
			`{"alg":"HS256","crit":[""]}`,
			`"crit" header is malformed: want a non-empty array of strings.`,
		},
		{
			"null crit",
			`{"alg":"HS256","crit":null}`,
			`"crit" header is malformed: want a non-empty array of strings.`,
		},
		{
			"no crit header",
			`{"alg":"HS256","typ":"JWT"}`,
			"",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := signHS("HS256", tc.header, payloadWith(t, nil), testStrongSecret)
			a := analyzeToken(t, token, Options{})
			if tc.want == "" {
				requireOnly(t, a)
				return
			}
			requireOnly(t, a, "JWT-014")
			f := requireFinding(t, a, "JWT-014", "")
			if f.Detail != tc.want {
				t.Fatalf("detail = %q, want %q", f.Detail, tc.want)
			}
			if f.Severity != SeverityMedium {
				t.Fatalf("severity = %s", f.Severity)
			}
		})
	}
}

func TestRuleMissingOrUnknownAlg(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   string // empty: no finding expected
	}{
		{"missing", `{"typ":"JWT"}`, `Header has no "alg" (algorithm) field.`},
		{"null", `{"alg":null}`, `Header has no "alg" (algorithm) field.`},
		{"number", `{"alg":256}`, `Header "alg" is not a string (got number).`},
		{"array", `{"alg":["HS256"]}`, `Header "alg" is not a string (got array).`},
		{"unknown", `{"alg":"HS257"}`, `Header alg "HS257" is not a supported JWS algorithm.`},
		{"empty string", `{"alg":""}`, `Header alg "" is not a supported JWS algorithm.`},
		{"lower case is unknown", `{"alg":"hs256"}`, `Header alg "hs256" is not a supported JWS algorithm.`},
		{"none is handled by alg-none", `{"alg":"none"}`, "JWT-001"},
		{"None is handled by alg-none", `{"alg":"None"}`, "JWT-001"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := makeToken(tc.header, payloadWith(t, nil), []byte{1, 2, 3})
			a := analyzeToken(t, token, Options{})
			if tc.want == "" {
				requireOnly(t, a)
				return
			}
			if tc.want == "JWT-001" {
				requireOnly(t, a, "JWT-001")
				if findingByID(a, "JWT-015") != nil {
					t.Fatalf("JWT-015 fired for alg none")
				}
				return
			}
			requireOnly(t, a, "JWT-015")
			f := requireFinding(t, a, "JWT-015", "")
			if f.Detail != tc.want {
				t.Fatalf("detail = %q, want %q", f.Detail, tc.want)
			}
			if f.Severity != SeverityHigh {
				t.Fatalf("severity = %s", f.Severity)
			}
		})
	}
	t.Run("all supported algorithms pass", func(t *testing.T) {
		for _, alg := range []string{
			"HS256", "HS384", "HS512",
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
			"PS256", "PS384", "PS512",
			"EdDSA",
		} {
			if !supportedAlgs[alg] {
				t.Fatalf("%s missing from supportedAlgs", alg)
			}
			header := fmt.Sprintf(`{"alg":%q}`, alg)
			token := makeToken(header, payloadWith(t, nil), []byte{1, 2, 3})
			a := analyzeToken(t, token, Options{})
			if findingByID(a, "JWT-015") != nil {
				t.Fatalf("JWT-015 fired for supported alg %s", alg)
			}
		}
	})
}

func TestRuleMissingSignature(t *testing.T) {
	cases := []struct {
		name    string
		header  string
		want    string // empty: no finding expected
		wantIDs []string
	}{
		{"HS256 empty signature", `{"alg":"HS256"}`, `Header alg is "HS256" but the signature segment is empty.`, []string{"JWT-016"}},
		{"RS256 empty signature", `{"alg":"RS256"}`, `Header alg is "RS256" but the signature segment is empty.`, []string{"JWT-016"}},
		{"EdDSA empty signature", `{"alg":"EdDSA"}`, `Header alg is "EdDSA" but the signature segment is empty.`, []string{"JWT-016"}},
		{"none is exempt", `{"alg":"none"}`, "", []string{"JWT-001"}},
		{"missing alg is exempt", `{"typ":"JWT"}`, "", []string{"JWT-015"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := makeToken(tc.header, payloadWith(t, nil), nil)
			a := analyzeToken(t, token, Options{})
			requireOnly(t, a, tc.wantIDs...)
			if tc.want == "" {
				return
			}
			f := requireFinding(t, a, "JWT-016", "")
			if f.Detail != tc.want {
				t.Fatalf("detail = %q, want %q", f.Detail, tc.want)
			}
			if f.Severity != SeverityCritical {
				t.Fatalf("severity = %s", f.Severity)
			}
		})
	}
	t.Run("signature present has no finding", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
}

func TestRuleNbfAfterExp(t *testing.T) {
	nbf := testNow.Add(2 * time.Hour)
	exp := testNow.Add(time.Hour)
	a := analyzeToken(t, strongToken(t, map[string]any{"nbf": nbf.Unix(), "exp": exp.Unix()}), Options{})
	requireOnly(t, a, "JWT-006", "JWT-017")
	want := fmt.Sprintf("nbf (%s) is after exp (%s): the token is never valid.", nbf.Format(time.RFC3339), exp.Format(time.RFC3339))
	f := requireFinding(t, a, "JWT-017", want)
	if f.Severity != SeverityHigh {
		t.Fatalf("severity = %s", f.Severity)
	}
}

func TestRuleNbfAfterExpBoundaries(t *testing.T) {
	t.Run("nbf equal to exp does not fire", func(t *testing.T) {
		exp := testNow.Add(time.Hour).Unix()
		a := analyzeToken(t, strongToken(t, map[string]any{"nbf": exp, "exp": exp}), Options{})
		requireOnly(t, a, "JWT-006")
		if findingByID(a, "JWT-017") != nil {
			t.Fatalf("JWT-017 fired for nbf equal to exp")
		}
	})
	t.Run("nbf before exp does not fire", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		requireOnly(t, a)
	})
	t.Run("missing nbf does not fire", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"nbf": nil}), Options{})
		requireOnly(t, a, "JWT-008")
	})
	t.Run("past window does not fire", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{
			"nbf": testNow.Add(-2 * time.Hour).Unix(),
			"exp": testNow.Add(-time.Hour).Unix(),
		}), Options{})
		requireOnly(t, a, "JWT-004")
		if findingByID(a, "JWT-017") != nil {
			t.Fatalf("JWT-017 fired for nbf before exp")
		}
	})
}

func TestRuleIatInFuture(t *testing.T) {
	iat := testNow.Add(6 * time.Minute)
	a := analyzeToken(t, strongToken(t, map[string]any{"iat": iat.Unix()}), Options{})
	requireOnly(t, a, "JWT-018")
	want := fmt.Sprintf("iat is %s, 6m0s after now.", iat.Format(time.RFC3339))
	f := requireFinding(t, a, "JWT-018", want)
	if f.Severity != SeverityMedium {
		t.Fatalf("severity = %s", f.Severity)
	}
}

func TestRuleIatInFutureBoundaries(t *testing.T) {
	t.Run("five minutes is within skew", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"iat": testNow.Add(IatFutureSkew).Unix()}), Options{})
		requireOnly(t, a)
	})
	t.Run("one hour in the future", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"iat": testNow.Add(time.Hour).Unix()}), Options{})
		requireOnly(t, a, "JWT-018")
		requireFinding(t, a, "JWT-018", "1h0m0s after now")
	})
	t.Run("missing iat does not fire", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"iat": nil}), Options{})
		requireOnly(t, a, "JWT-007")
	})
	t.Run("malformed iat does not fire", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"iat": "later"}), Options{})
		requireOnly(t, a, "JWT-007")
	})
}

func TestAllRulesCatalog(t *testing.T) {
	want := []Rule{
		{"JWT-001", "alg-none", SeverityCritical, `Algorithm "none" allows unsigned tokens`},
		{"JWT-002", "weak-hmac-secret", SeverityHigh, "Weak HMAC secret found in dictionary"},
		{"JWT-003", "missing-exp", SeverityMedium, `Missing or invalid "exp" claim`},
		{"JWT-004", "token-expired", SeverityHigh, "Token has expired"},
		{"JWT-005", "exp-too-far", SeverityMedium, "Token lifetime is longer than 365 days"},
		{"JWT-006", "nbf-in-future", SeverityMedium, `Token is not valid yet ("nbf" is in the future)`},
		{"JWT-007", "missing-iat", SeverityLow, `Missing or invalid "iat" claim`},
		{"JWT-008", "missing-nbf", SeverityLow, `Missing or invalid "nbf" claim`},
		{"JWT-009", "kid-injection", SeverityHigh, `Suspicious "kid" header value`},
		{"JWT-010", "key-injection-header", SeverityHigh, "Remote or embedded key in token header"},
		{"JWT-011", "sensitive-claims", SeverityHigh, "Sensitive data in token payload"},
		{"JWT-012", "broad-scope", SeverityHigh, "Overly broad scope or role"},
		{"JWT-013", "duplicate-json-key", SeverityMedium, "Duplicate JSON key in token"},
		{"JWT-014", "unsupported-crit", SeverityMedium, `Unsupported "crit" header extension`},
		{"JWT-015", "missing-or-unknown-alg", SeverityHigh, `Missing or unknown "alg" header`},
		{"JWT-016", "missing-signature", SeverityCritical, "Missing signature for signed algorithm"},
		{"JWT-017", "nbf-after-exp", SeverityHigh, `"nbf" is after "exp"`},
		{"JWT-018", "iat-in-future", SeverityMedium, `"iat" is in the future`},
	}
	got := AllRules()
	if len(got) != len(want) {
		t.Fatalf("AllRules() has %d rules, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rule %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(got) < 12 {
		t.Fatalf("catalog has %d rules, want at least 12", len(got))
	}
	seenID := map[string]bool{}
	seenName := map[string]bool{}
	for _, r := range got {
		if seenID[r.ID] {
			t.Fatalf("duplicate rule ID %s", r.ID)
		}
		seenID[r.ID] = true
		if seenName[r.Name] {
			t.Fatalf("duplicate rule name %s", r.Name)
		}
		seenName[r.Name] = true
		if _, ok := SeverityRank(r.Severity); !ok {
			t.Fatalf("rule %s has invalid severity %q", r.ID, r.Severity)
		}
		if r.Title == "" {
			t.Fatalf("rule %s has no title", r.ID)
		}
	}
	sorted := sort.SliceIsSorted(got, func(i, j int) bool { return got[i].ID < got[j].ID })
	if !sorted {
		t.Fatalf("AllRules() is not sorted by ID")
	}
}

func TestAllRulesReturnsCopy(t *testing.T) {
	first := AllRules()
	first[0].Title = "mutated"
	second := AllRules()
	if second[0].Title == "mutated" {
		t.Fatalf("AllRules() exposes the internal catalog slice")
	}
}

func TestRuleByNameFindsEveryRule(t *testing.T) {
	for _, r := range AllRules() {
		got, ok := ruleByName(r.Name)
		if !ok || got != r {
			t.Fatalf("ruleByName(%q) = %+v, %v", r.Name, got, ok)
		}
	}
	if _, ok := ruleByName("does-not-exist"); ok {
		t.Fatalf("ruleByName found an unknown rule")
	}
}

func TestEveryRuleIsReachable(t *testing.T) {
	headerB := `{"alg":"HS256","typ":"JWT","typ":"JWT","kid":"../x","jku":"http://attacker.example/jwks.json","crit":["b64"],"b64":false}`
	payloadB := fmt.Sprintf(`{"sub":"x","iat":%d,"nbf":%d,"exp":%d,"scope":"*"}`,
		testNow.Add(6*time.Minute).Unix(),
		testNow.Add(30*24*time.Hour).Unix(),
		testNow.Add(20*24*time.Hour).Unix())
	tokens := []string{
		makeToken(`{"alg":"none","typ":"JWT"}`, `{"sub":"bob","email":"bob@example.test","scope":"admin"}`, nil),
		signHS("HS256", headerB, payloadB, "secret"),
		makeToken(`{"alg":"BOGUS"}`, payloadWith(t, map[string]any{"exp": testNow.Add(400 * 24 * time.Hour).Unix()}), []byte{1, 2, 3}),
		makeToken(`{"alg":"RS256"}`, payloadWith(t, map[string]any{
			"exp": testNow.Add(-time.Hour).Unix(),
			"iat": testNow.Add(-2 * time.Hour).Unix(),
			"nbf": testNow.Add(-2 * time.Hour).Unix(),
		}), []byte{1, 2, 3}),
		makeToken(`{"alg":"ES256"}`, payloadWith(t, nil), nil),
	}
	seen := map[string]bool{}
	for _, token := range tokens {
		a := analyzeToken(t, token, Options{})
		for _, f := range a.Findings {
			seen[f.ID] = true
		}
	}
	for _, r := range AllRules() {
		if !seen[r.ID] {
			t.Fatalf("rule %s %s was not triggered by any test token", r.ID, r.Name)
		}
	}
}

func TestFindingFieldsMatchRule(t *testing.T) {
	// Token A from TestEveryRuleIsReachable triggers several rules at once;
	// confirm that each finding copies id, name, severity and title from the
	// catalog.
	token := makeToken(`{"alg":"none","typ":"JWT"}`, `{"sub":"bob","email":"bob@example.test","scope":"admin"}`, nil)
	a := analyzeToken(t, token, Options{})
	if len(a.Findings) < 4 {
		t.Fatalf("expected several findings, got %v", findingIDs(a))
	}
	for _, f := range a.Findings {
		r, ok := ruleByName(f.Name)
		if !ok {
			t.Fatalf("finding %s has unknown rule name %q", f.ID, f.Name)
		}
		if f.ID != r.ID || f.Severity != r.Severity || f.Title != r.Title {
			t.Fatalf("finding %+v does not match rule %+v", f, r)
		}
		if f.Detail == "" {
			t.Fatalf("finding %s has an empty detail", f.ID)
		}
	}
}
