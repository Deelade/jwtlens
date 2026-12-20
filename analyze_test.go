package jwtlens

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestAnalyzeCleanToken(t *testing.T) {
	token := signHS("HS256",
		`{"alg":"HS256","typ":"JWT","kid":"2026-12-key-01"}`,
		payloadWith(t, map[string]any{"iss": "https://auth.example.test", "aud": "api", "scope": "read write"}),
		testStrongSecret)
	a := analyzeToken(t, token, Options{})
	if len(a.Findings) != 0 {
		t.Fatalf("findings = %v, want none", findingIDs(a))
	}
	if a.Score != 0 || a.Risk != "none" {
		t.Fatalf("score=%d risk=%s, want 0/none", a.Score, a.Risk)
	}
	if a.Algorithm != "HS256" {
		t.Fatalf("algorithm = %q", a.Algorithm)
	}
	for _, sev := range []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow} {
		if a.Counts[sev] != 0 {
			t.Fatalf("counts[%s] = %d, want 0", sev, a.Counts[sev])
		}
	}
	if a.Header["kid"] != "2026-12-key-01" {
		t.Fatalf("header = %#v", a.Header)
	}
	if a.Payload["scope"] != "read write" {
		t.Fatalf("payload = %#v", a.Payload)
	}
}

func TestAnalyzeDecodeError(t *testing.T) {
	for _, raw := range []string{"not-a-token", "", "a.b.c.d", "e30.e30.!!!"} {
		a, err := Analyze(raw, Options{Now: testNow})
		if err == nil {
			t.Fatalf("Analyze(%q) succeeded: %+v", raw, a)
		}
		if a != nil {
			t.Fatalf("Analyze(%q) returned an analysis with an error", raw)
		}
	}
}

func TestAnalyzeDefaultNowUsesCurrentTime(t *testing.T) {
	now := time.Now().UTC()
	payload := fmt.Sprintf(`{"sub":"alice","iat":%d,"nbf":%d,"exp":%d}`,
		now.Add(-time.Minute).Unix(), now.Add(-time.Minute).Unix(), now.Add(time.Hour).Unix())
	valid := signHS("HS256", `{"alg":"HS256"}`, payload, testStrongSecret)
	a, err := Analyze(valid, Options{})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(a.Findings) != 0 {
		t.Fatalf("findings = %v, want none with the current clock", findingIDs(a))
	}
	expiredPayload := fmt.Sprintf(`{"sub":"alice","iat":%d,"nbf":%d,"exp":%d}`,
		now.Add(-3*time.Hour).Unix(), now.Add(-3*time.Hour).Unix(), now.Add(-2*time.Hour).Unix())
	expired := signHS("HS256", `{"alg":"HS256"}`, expiredPayload, testStrongSecret)
	a, err = Analyze(expired, Options{})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	requireOnly(t, a, "JWT-004")
}

func TestAnalyzeRiskLevels(t *testing.T) {
	t.Run("clean is none", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, nil), Options{})
		if a.Score != 0 || a.Risk != "none" {
			t.Fatalf("score=%d risk=%s", a.Score, a.Risk)
		}
	})
	t.Run("two low findings score 6 and risk low", func(t *testing.T) {
		a := analyzeToken(t, strongToken(t, map[string]any{"iat": nil, "nbf": nil}), Options{})
		requireOnly(t, a, "JWT-007", "JWT-008")
		if a.Score != 6 || a.Risk != "low" {
			t.Fatalf("score=%d risk=%s, want 6/low", a.Score, a.Risk)
		}
	})
	t.Run("one critical scores 40 and risk medium", func(t *testing.T) {
		token := makeToken(`{"alg":"none","typ":"JWT"}`, payloadWith(t, nil), nil)
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-001")
		if a.Score != 40 || a.Risk != "medium" {
			t.Fatalf("score=%d risk=%s, want 40/medium", a.Score, a.Risk)
		}
	})
	t.Run("two highs score 50 and risk high", func(t *testing.T) {
		token := signHS("HS256", `{"alg":"HS256","typ":"JWT"}`, payloadWith(t, map[string]any{"scope": "admin"}), "secret")
		a := analyzeToken(t, token, Options{})
		requireOnly(t, a, "JWT-002", "JWT-012")
		if a.Score != 50 || a.Risk != "high" {
			t.Fatalf("score=%d risk=%s, want 50/high", a.Score, a.Risk)
		}
	})
	t.Run("score is capped at 100 and risk critical", func(t *testing.T) {
		header := `{"alg":"HS256","typ":"JWT","typ":"JWT","kid":"../x","jku":"http://attacker.example/jwks.json","crit":["b64"],"b64":false}`
		payload := fmt.Sprintf(`{"sub":"x","iat":%d,"nbf":%d,"exp":%d,"scope":"*"}`,
			testNow.Add(6*time.Minute).Unix(),
			testNow.Add(30*24*time.Hour).Unix(),
			testNow.Add(20*24*time.Hour).Unix())
		a := analyzeToken(t, signHS("HS256", header, payload, "secret"), Options{})
		if len(a.Findings) < 8 {
			t.Fatalf("expected many findings, got %v", findingIDs(a))
		}
		if a.Score != 100 || a.Risk != "critical" {
			t.Fatalf("score=%d risk=%s, want 100/critical", a.Score, a.Risk)
		}
	})
}

func TestAnalyzeFindingsSortedWithCounts(t *testing.T) {
	header := `{"alg":"HS256","kid":"../x","typ":"JWT","typ":"JWT"}`
	payload := fmt.Sprintf(`{"sub":"alice","email":"alice@example.test","scope":"read admin","iat":%d,"nbf":%d,"exp":%d}`,
		testNow.Add(-time.Hour).Unix(), testNow.Add(-time.Hour).Unix(), testNow.Add(-time.Hour).Unix())
	a := analyzeToken(t, signHS("HS256", header, payload, "secret"), Options{})
	wantIDs := []string{"JWT-002", "JWT-004", "JWT-009", "JWT-011", "JWT-012", "JWT-013"}
	gotIDs := findingIDs(a)
	if len(gotIDs) != len(wantIDs) {
		t.Fatalf("findings = %v, want %v", gotIDs, wantIDs)
	}
	for i := range wantIDs {
		if gotIDs[i] != wantIDs[i] {
			t.Fatalf("findings order = %v, want %v", gotIDs, wantIDs)
		}
	}
	wantSev := []string{"high", "high", "high", "high", "high", "medium"}
	for i, f := range a.Findings {
		if f.Severity != wantSev[i] {
			t.Fatalf("finding %s severity = %s, want %s", f.ID, f.Severity, wantSev[i])
		}
	}
	if a.Counts[SeverityCritical] != 0 || a.Counts[SeverityHigh] != 5 || a.Counts[SeverityMedium] != 1 || a.Counts[SeverityLow] != 0 {
		t.Fatalf("counts = %v", a.Counts)
	}
	if a.Score != 100 || a.Risk != "critical" {
		t.Fatalf("score=%d risk=%s", a.Score, a.Risk)
	}
}

func TestAnalyzePayloadAndHeaderEchoed(t *testing.T) {
	token := signHS("HS256", `{"alg":"HS256","typ":"JWT"}`, payloadWith(t, map[string]any{"exp": 1797728400}), testStrongSecret)
	a := analyzeToken(t, token, Options{})
	exp, ok := a.Payload["exp"].(json.Number)
	if !ok || exp.String() != "1797728400" {
		t.Fatalf("payload exp = %#v, want json.Number 1797728400", a.Payload["exp"])
	}
	if a.Header["typ"] != "JWT" {
		t.Fatalf("header typ = %#v", a.Header["typ"])
	}
}

func TestAnalyzeExtraSecretsSliceNotModified(t *testing.T) {
	extra := []string{"alpha", "beta"}
	token := signHS("HS256", `{"alg":"HS256"}`, payloadWith(t, nil), "beta")
	_ = analyzeToken(t, token, Options{ExtraSecrets: extra})
	if extra[0] != "alpha" || extra[1] != "beta" {
		t.Fatalf("ExtraSecrets was modified: %v", extra)
	}
}

func TestAnalyzeNowIsNormalizedToUTC(t *testing.T) {
	loc := time.FixedZone("test", 5*3600)
	nowLocal := testNow.In(loc)
	a := analyzeToken(t, strongToken(t, nil), Options{Now: nowLocal})
	if len(a.Findings) != 0 {
		t.Fatalf("findings = %v, want none for the same instant in another zone", findingIDs(a))
	}
	expired := analyzeToken(t, strongToken(t, map[string]any{"exp": testNow.Add(-time.Hour).Unix()}), Options{Now: nowLocal})
	requireFinding(t, expired, "JWT-004", "exp is 2026-12-19T23:00:00Z, 1h0m0s before now.")
}
