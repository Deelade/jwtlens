package jwtlens

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestFormatTextNoFindings(t *testing.T) {
	a := &Analysis{
		Algorithm: "HS256",
		Findings:  []Finding{},
		Score:     0,
		Risk:      "none",
		Counts:    map[string]int{SeverityCritical: 0, SeverityHigh: 0, SeverityMedium: 0, SeverityLow: 0},
	}
	want := "Algorithm: HS256\n" +
		"Risk score: 0/100 (none)\n" +
		"Findings: 0 (critical 0, high 0, medium 0, low 0)\n" +
		"\n" +
		"No findings.\n"
	if got := FormatText(a); got != want {
		t.Fatalf("FormatText =\n%q\nwant\n%q", got, want)
	}
}

func TestFormatTextWithFindings(t *testing.T) {
	token := makeToken(`{"alg":"none","typ":"JWT"}`,
		`{"sub":"bob","email":"bob@example.test","iat":1797717600,"nbf":1797717600,"exp":1797721200}`, nil)
	a := analyzeToken(t, token, Options{})
	want := "Algorithm: none\n" +
		"Risk score: 90/100 (critical)\n" +
		"Findings: 3 (critical 1, high 2, medium 0, low 0)\n" +
		"\n" +
		"[CRITICAL] JWT-001 alg-none - Algorithm \"none\" allows unsigned tokens\n" +
		"  Header alg is \"none\": the token is unsigned and anyone can forge its payload.\n" +
		"\n" +
		"[HIGH] JWT-004 token-expired - Token has expired\n" +
		"  exp is 2026-12-19T23:00:00Z, 1h0m0s before now.\n" +
		"\n" +
		"[HIGH] JWT-011 sensitive-claims - Sensitive data in token payload\n" +
		"  Payload has sensitive claim(s): email.\n"
	if got := FormatText(a); got != want {
		t.Fatalf("FormatText =\n%s\nwant\n%s", got, want)
	}
}

func TestFormatTextMissingAlgorithm(t *testing.T) {
	a := &Analysis{
		Algorithm: "",
		Findings:  []Finding{},
		Score:     0,
		Risk:      "none",
		Counts:    map[string]int{},
	}
	got := FormatText(a)
	if !strings.HasPrefix(got, "Algorithm: (missing)\n") {
		t.Fatalf("FormatText = %q, want (missing) algorithm", got)
	}
	if !strings.HasSuffix(got, "No findings.\n") {
		t.Fatalf("FormatText = %q, want no-findings suffix", got)
	}
}

func TestFormatTextNilCounts(t *testing.T) {
	a := &Analysis{Algorithm: "HS256", Risk: "none"}
	got := FormatText(a)
	if !strings.Contains(got, "Findings: 0 (critical 0, high 0, medium 0, low 0)") {
		t.Fatalf("FormatText = %q", got)
	}
}

func TestAnalysisJSONShape(t *testing.T) {
	a := analyzeToken(t, strongToken(t, nil), Options{})
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	text := string(data)
	if !strings.Contains(text, `"findings":[]`) {
		t.Fatalf("JSON findings should be an empty array, got %s", text)
	}
	if !strings.Contains(text, `"counts":{"critical":0,"high":0,"low":0,"medium":0}`) {
		t.Fatalf("JSON counts missing: %s", text)
	}
	if !strings.Contains(text, `"risk":"none"`) || !strings.Contains(text, `"score":0`) {
		t.Fatalf("JSON risk/score missing: %s", text)
	}
	var back map[string]any
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	for _, key := range []string{"algorithm", "header", "payload", "findings", "score", "risk", "counts"} {
		if _, ok := back[key]; !ok {
			t.Fatalf("JSON missing key %q: %s", key, text)
		}
	}
}

func TestRiskLabel(t *testing.T) {
	cases := []struct {
		score int
		want  string
	}{
		{-5, "none"},
		{0, "none"},
		{1, "low"},
		{3, "low"},
		{24, "low"},
		{25, "medium"},
		{40, "medium"},
		{49, "medium"},
		{50, "high"},
		{74, "high"},
		{75, "critical"},
		{100, "critical"},
	}
	for _, tc := range cases {
		if got := riskLabel(tc.score); got != tc.want {
			t.Errorf("riskLabel(%d) = %q, want %q", tc.score, got, tc.want)
		}
	}
}

func TestScoreFindings(t *testing.T) {
	cases := []struct {
		name string
		in   []Finding
		want int
	}{
		{"none", nil, 0},
		{"one low", []Finding{{Severity: SeverityLow}}, 3},
		{"one medium", []Finding{{Severity: SeverityMedium}}, 10},
		{"one high", []Finding{{Severity: SeverityHigh}}, 25},
		{"one critical", []Finding{{Severity: SeverityCritical}}, 40},
		{"two highs", []Finding{{Severity: SeverityHigh}, {Severity: SeverityHigh}}, 50},
		{"low medium high", []Finding{{Severity: SeverityLow}, {Severity: SeverityMedium}, {Severity: SeverityHigh}}, 38},
		{"capped at 100", []Finding{{Severity: SeverityCritical}, {Severity: SeverityCritical}, {Severity: SeverityCritical}}, 100},
		{"unknown severity ignored", []Finding{{Severity: "info"}}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scoreFindings(tc.in); got != tc.want {
				t.Fatalf("scoreFindings = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSeverityRankAndParse(t *testing.T) {
	cases := []struct {
		in    string
		rank  int
		valid bool
		norm  string
	}{
		{"low", 0, true, "low"},
		{"LOW", 0, true, "low"},
		{" medium ", 1, true, "medium"},
		{"High", 2, true, "high"},
		{"critical", 3, true, "critical"},
		{"", 0, false, ""},
		{"info", 0, false, ""},
		{"none", 0, false, ""},
	}
	for _, tc := range cases {
		rank, ok := SeverityRank(tc.in)
		if ok != tc.valid || (ok && rank != tc.rank) {
			t.Errorf("SeverityRank(%q) = %d, %v; want %d, %v", tc.in, rank, ok, tc.rank, tc.valid)
		}
		norm, ok := ParseSeverity(tc.in)
		if ok != tc.valid || norm != tc.norm {
			t.Errorf("ParseSeverity(%q) = %q, %v; want %q, %v", tc.in, norm, ok, tc.norm, tc.valid)
		}
	}
}

func TestAtLeast(t *testing.T) {
	cases := []struct {
		sev, min string
		want     bool
	}{
		{"low", "low", true},
		{"low", "medium", false},
		{"medium", "medium", true},
		{"medium", "low", true},
		{"high", "medium", true},
		{"high", "critical", false},
		{"critical", "critical", true},
		{"critical", "low", true},
		{"bogus", "low", false},
		{"high", "bogus", false},
	}
	for _, tc := range cases {
		if got := AtLeast(tc.sev, tc.min); got != tc.want {
			t.Errorf("AtLeast(%q, %q) = %v, want %v", tc.sev, tc.min, got, tc.want)
		}
	}
}

func TestJSONNumberMarshalInAnalysis(t *testing.T) {
	token := signHS("HS256", `{"alg":"HS256"}`, `{"exp":1797728400}`, testStrongSecret)
	a := analyzeToken(t, token, Options{Now: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)})
	data, err := json.Marshal(a.Payload)
	if err != nil {
		t.Fatalf("Marshal payload: %v", err)
	}
	if got := string(data); got != `{"exp":1797728400}` {
		t.Fatalf("payload JSON = %s", got)
	}
}
