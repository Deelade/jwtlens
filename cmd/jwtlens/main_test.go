package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	jwtlens "github.com/Deelade/jwtlens"
)

const (
	testNowStr  = "2026-12-20T00:00:00Z"
	cliSecret   = "jwtlens-test-strong-secret-0123456789abcdef"
	weakSecret  = "secret"
	examplesDir = "../../examples"
)

var cliNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func cliB64(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func cliSignHS256(headerJSON, payloadJSON, secret string) string {
	h := cliB64(headerJSON)
	p := cliB64(payloadJSON)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func cliValidPayload(extra string) string {
	base := fmt.Sprintf(`"sub":"alice","iat":%d,"nbf":%d,"exp":%d`,
		cliNow.Add(-time.Minute).Unix(), cliNow.Add(-time.Minute).Unix(), cliNow.Add(time.Hour).Unix())
	if extra == "" {
		return "{" + base + "}"
	}
	return "{" + base + "," + extra + "}"
}

func cleanCLIToken() string {
	return cliSignHS256(`{"alg":"HS256","typ":"JWT","kid":"2026-12-key-01"}`, cliValidPayload(""), cliSecret)
}

func weakCLIToken() string {
	return cliSignHS256(`{"alg":"HS256","typ":"JWT"}`, cliValidPayload(`"scope":"read write admin"`), weakSecret)
}

func runCLI(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

type cliFinding struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type cliAnalysis struct {
	Algorithm string         `json:"algorithm"`
	Header    map[string]any `json:"header"`
	Payload   map[string]any `json:"payload"`
	Findings  []cliFinding   `json:"findings"`
	Score     int            `json:"score"`
	Risk      string         `json:"risk"`
	Counts    map[string]int `json:"counts"`
}

func decodeAnalysis(t *testing.T, out string) cliAnalysis {
	t.Helper()
	var a cliAnalysis
	if err := json.Unmarshal([]byte(out), &a); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	return a
}

func TestCLIVersion(t *testing.T) {
	code, out, errOut := runCLI(t, "", "version")
	if code != 0 || out != "jwtlens 0.1.0\n" || errOut != "" {
		t.Fatalf("version: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = runCLI(t, "", "--version")
	if code != 0 || out != "jwtlens 0.1.0\n" {
		t.Fatalf("--version: code=%d out=%q", code, out)
	}
}

func TestCLIHelpAndNoArgs(t *testing.T) {
	for _, flag := range []string{"help", "--help", "-h"} {
		code, out, errOut := runCLI(t, "", flag)
		if code != 0 || errOut != "" {
			t.Fatalf("%s: code=%d stderr=%q", flag, code, errOut)
		}
		if !strings.Contains(out, "Usage:") || !strings.Contains(out, "analyze") || !strings.Contains(out, "crack") {
			t.Fatalf("%s output missing usage: %q", flag, out)
		}
	}
	code, out, errOut := runCLI(t, "")
	if code != 2 {
		t.Fatalf("no args exit code = %d, want 2", code)
	}
	if out != "" || !strings.Contains(errOut, "Usage:") {
		t.Fatalf("no args: stdout=%q stderr=%q", out, errOut)
	}
	for _, sub := range []string{"analyze", "rules", "crack"} {
		code, _, errOut := runCLI(t, "", sub, "--help")
		if code != 0 || !strings.Contains(errOut, "Usage: jwtlens "+sub) {
			t.Fatalf("%s --help: code=%d stderr=%q", sub, code, errOut)
		}
	}
}

func TestCLIUnknownCommand(t *testing.T) {
	code, out, errOut := runCLI(t, "", "frobnicate")
	if code != 2 || out != "" || !strings.Contains(errOut, `unknown command "frobnicate"`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestCLIAnalyzeCleanText(t *testing.T) {
	code, out, errOut := runCLI(t, "", "analyze", cleanCLIToken(), "--now", testNowStr)
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	want := "Algorithm: HS256\n" +
		"Risk score: 0/100 (none)\n" +
		"Findings: 0 (critical 0, high 0, medium 0, low 0)\n" +
		"\n" +
		"No findings.\n"
	if out != want {
		t.Fatalf("stdout =\n%q\nwant\n%q", out, want)
	}
}

func TestCLIAnalyzeCleanJSON(t *testing.T) {
	code, out, errOut := runCLI(t, "", "analyze", cleanCLIToken(), "--now", testNowStr, "--format", "json")
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, `"findings": []`) {
		t.Fatalf("stdout has no empty findings array:\n%s", out)
	}
	a := decodeAnalysis(t, out)
	if a.Algorithm != "HS256" || a.Score != 0 || a.Risk != "none" || len(a.Findings) != 0 {
		t.Fatalf("analysis = %+v", a)
	}
	if a.Counts["critical"] != 0 || a.Counts["high"] != 0 || a.Counts["medium"] != 0 || a.Counts["low"] != 0 {
		t.Fatalf("counts = %v", a.Counts)
	}
	if a.Header["alg"] != "HS256" || a.Payload["sub"] != "alice" {
		t.Fatalf("header/payload = %v / %v", a.Header, a.Payload)
	}
}

func TestCLIAnalyzeWeakText(t *testing.T) {
	code, out, errOut := runCLI(t, "", "analyze", weakCLIToken(), "--now", testNowStr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, errOut)
	}
	want := "Algorithm: HS256\n" +
		"Risk score: 50/100 (high)\n" +
		"Findings: 2 (critical 0, high 2, medium 0, low 0)\n" +
		"\n" +
		"[HIGH] JWT-002 weak-hmac-secret - Weak HMAC secret found in dictionary\n" +
		"  HMAC secret \"secret\" matches the signature (built-in wordlist, candidate #1).\n" +
		"\n" +
		"[HIGH] JWT-012 broad-scope - Overly broad scope or role\n" +
		"  Broad grants found: scope=\"admin\".\n"
	if out != want {
		t.Fatalf("stdout =\n%q\nwant\n%q", out, want)
	}
	if errOut != "" {
		t.Fatalf("stderr = %q", errOut)
	}
}

func TestCLIAnalyzeWeakJSON(t *testing.T) {
	code, out, errOut := runCLI(t, "", "analyze", weakCLIToken(), "--now", testNowStr, "--format", "json")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 (stderr=%q)", code, errOut)
	}
	a := decodeAnalysis(t, out)
	if a.Score != 50 || a.Risk != "high" || a.Algorithm != "HS256" {
		t.Fatalf("analysis = %+v", a)
	}
	if len(a.Findings) != 2 {
		t.Fatalf("findings = %+v", a.Findings)
	}
	if a.Findings[0].ID != "JWT-002" || a.Findings[0].Name != "weak-hmac-secret" || a.Findings[1].ID != "JWT-012" {
		t.Fatalf("findings = %+v", a.Findings)
	}
	if a.Counts["high"] != 2 || a.Counts["critical"] != 0 || a.Counts["medium"] != 0 || a.Counts["low"] != 0 {
		t.Fatalf("counts = %v", a.Counts)
	}
}

func TestCLIAnalyzeExpiredToken(t *testing.T) {
	payload := fmt.Sprintf(`"sub":"alice","iat":%d,"nbf":%d,"exp":%d`,
		cliNow.Add(-2*time.Hour).Unix(), cliNow.Add(-2*time.Hour).Unix(), cliNow.Add(-time.Hour).Unix())
	token := cliSignHS256(`{"alg":"HS256"}`, "{"+payload+"}", cliSecret)
	code, out, _ := runCLI(t, "", "analyze", token, "--now", testNowStr)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(out, "[HIGH] JWT-004 token-expired - Token has expired\n  exp is 2026-12-19T23:00:00Z, 1h0m0s before now.\n") {
		t.Fatalf("stdout =\n%s", out)
	}
}

func TestCLIAnalyzeMinSeverityWithLowFindings(t *testing.T) {
	payload := fmt.Sprintf(`{"sub":"alice","exp":%d}`, cliNow.Add(time.Hour).Unix())
	token := cliSignHS256(`{"alg":"HS256"}`, payload, cliSecret)

	code, outLow, _ := runCLI(t, "", "analyze", token, "--now", testNowStr)
	if code != 1 {
		t.Fatalf("default exit code = %d, want 1", code)
	}
	if !strings.Contains(outLow, "Risk score: 6/100 (low)") {
		t.Fatalf("stdout =\n%s", outLow)
	}
	if !strings.Contains(outLow, "[LOW] JWT-007 missing-iat") || !strings.Contains(outLow, "[LOW] JWT-008 missing-nbf") {
		t.Fatalf("stdout =\n%s", outLow)
	}
	if strings.Index(outLow, "JWT-007") > strings.Index(outLow, "JWT-008") {
		t.Fatalf("findings are not sorted by rule ID:\n%s", outLow)
	}

	for _, sev := range []string{"medium", "high", "critical"} {
		code, out, errOut := runCLI(t, "", "analyze", token, "--now", testNowStr, "--min-severity", sev)
		if code != 0 {
			t.Fatalf("--min-severity %s exit code = %d, want 0 (stderr=%q)", sev, code, errOut)
		}
		if out != outLow {
			t.Fatalf("--min-severity %s changed the report:\n%s", sev, out)
		}
	}
	code, _, _ = runCLI(t, "", "analyze", token, "--now", testNowStr, "--min-severity", "low")
	if code != 1 {
		t.Fatalf("--min-severity low exit code = %d, want 1", code)
	}
}

func TestCLIAnalyzeMinSeverityWithHighFindings(t *testing.T) {
	token := weakCLIToken()
	for _, sev := range []string{"low", "medium", "high"} {
		code, _, _ := runCLI(t, "", "analyze", token, "--now", testNowStr, "--min-severity", sev)
		if code != 1 {
			t.Fatalf("--min-severity %s exit code = %d, want 1", sev, code)
		}
	}
	code, out, _ := runCLI(t, "", "analyze", token, "--now", testNowStr, "--min-severity", "critical")
	if code != 0 {
		t.Fatalf("--min-severity critical exit code = %d, want 0", code)
	}
	if !strings.Contains(out, "[HIGH] JWT-002") {
		t.Fatalf("findings should still be printed when the threshold is not met:\n%s", out)
	}
}

func TestCLIAnalyzeFlagOrder(t *testing.T) {
	token := weakCLIToken()
	t.Run("flags after token", func(t *testing.T) {
		code, out, errOut := runCLI(t, "", "analyze", token, "--format", "json", "--now", testNowStr, "--min-severity", "high")
		if code != 1 || errOut != "" {
			t.Fatalf("code=%d stderr=%q", code, errOut)
		}
		a := decodeAnalysis(t, out)
		if a.Score != 50 || len(a.Findings) != 2 {
			t.Fatalf("analysis = %+v", a)
		}
	})
	t.Run("flags before token", func(t *testing.T) {
		code, out, errOut := runCLI(t, "", "analyze", "--format", "json", "--now", testNowStr, token)
		if code != 1 || errOut != "" {
			t.Fatalf("code=%d stderr=%q", code, errOut)
		}
		a := decodeAnalysis(t, out)
		if a.Score != 50 || len(a.Findings) != 2 {
			t.Fatalf("analysis = %+v", a)
		}
	})
	t.Run("single dash flags after token", func(t *testing.T) {
		code, out, errOut := runCLI(t, "", "analyze", cleanCLIToken(), "-format", "json", "-now", testNowStr)
		if code != 0 || errOut != "" {
			t.Fatalf("code=%d stderr=%q", code, errOut)
		}
		if a := decodeAnalysis(t, out); a.Risk != "none" {
			t.Fatalf("analysis = %+v", a)
		}
	})
	t.Run("equals form", func(t *testing.T) {
		code, out, _ := runCLI(t, "", "analyze", cleanCLIToken(), "--format=json", "--now="+testNowStr)
		if code != 0 {
			t.Fatalf("code=%d", code)
		}
		if a := decodeAnalysis(t, out); a.Score != 0 {
			t.Fatalf("analysis = %+v", a)
		}
	})
}

func TestCLIAnalyzeInputModes(t *testing.T) {
	t.Run("token file", func(t *testing.T) {
		path := writeTempFile(t, "clean.jwt", cleanCLIToken()+"\n")
		code, out, errOut := runCLI(t, "", "analyze", "--file", path, "--now", testNowStr)
		if code != 0 || errOut != "" || !strings.Contains(out, "No findings.") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
		}
	})
	t.Run("file dash reads stdin", func(t *testing.T) {
		code, out, errOut := runCLI(t, "Bearer "+cleanCLIToken()+"\n", "analyze", "--file", "-", "--now", testNowStr)
		if code != 0 || errOut != "" || !strings.Contains(out, "No findings.") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
		}
	})
	t.Run("dash reads stdin", func(t *testing.T) {
		code, out, errOut := runCLI(t, cleanCLIToken()+"\n", "analyze", "-", "--now", testNowStr)
		if code != 0 || errOut != "" || !strings.Contains(out, "No findings.") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
		}
	})
	t.Run("bearer prefix in argument", func(t *testing.T) {
		code, out, errOut := runCLI(t, "", "analyze", "  Bearer   "+cleanCLIToken()+"  ", "--now", testNowStr)
		if code != 0 || errOut != "" || !strings.Contains(out, "No findings.") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
		}
	})
	t.Run("lower case bearer on stdin with weak token", func(t *testing.T) {
		code, out, errOut := runCLI(t, "  bearer \n "+weakCLIToken()+"\n", "analyze", "-", "--now", testNowStr)
		if code != 1 || errOut != "" || !strings.Contains(out, "[HIGH] JWT-002") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
		}
	})
}

func TestCLIAnalyzeSecretWordlist(t *testing.T) {
	custom := "zebra-omega-42"
	token := cliSignHS256(`{"alg":"HS256","typ":"JWT"}`, cliValidPayload(""), custom)

	code, out, errOut := runCLI(t, "", "analyze", token, "--now", testNowStr)
	if code != 0 || !strings.Contains(out, "No findings.") {
		t.Fatalf("without wordlist: code=%d out=%q err=%q", code, out, errOut)
	}

	list := writeTempFile(t, "words.txt", "# candidates\n\nfirst-word\n  zebra-omega-42  \nlast-word\n")
	code, out, errOut = runCLI(t, "", "analyze", token, "--now", testNowStr, "--secret", list)
	if code != 1 || errOut != "" {
		t.Fatalf("with wordlist: code=%d err=%q", code, errOut)
	}
	wantLine := `HMAC secret "zebra-omega-42" matches the signature (wordlist, candidate #2).`
	if !strings.Contains(out, wantLine) {
		t.Fatalf("stdout missing %q:\n%s", wantLine, out)
	}
	if !strings.Contains(out, "[HIGH] JWT-002 weak-hmac-secret") {
		t.Fatalf("stdout missing weak-hmac-secret:\n%s", out)
	}
}

func TestCLIAnalyzeNowFlag(t *testing.T) {
	payload := fmt.Sprintf(`{"sub":"alice","iat":%d,"nbf":%d,"exp":%d}`,
		cliNow.Add(-2*time.Hour).Unix(), cliNow.Add(-2*time.Hour).Unix(), cliNow.Add(-time.Hour).Unix())
	token := cliSignHS256(`{"alg":"HS256"}`, payload, cliSecret)

	t.Run("at issue time the token is clean", func(t *testing.T) {
		code, out, errOut := runCLI(t, "", "analyze", token, "--now", "2026-12-19T22:00:00Z")
		if code != 0 || errOut != "" || !strings.Contains(out, "No findings.") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
		}
	})
	t.Run("at default demo time the token is expired", func(t *testing.T) {
		code, out, _ := runCLI(t, "", "analyze", token, "--now", testNowStr)
		if code != 1 || !strings.Contains(out, "[HIGH] JWT-004") {
			t.Fatalf("code=%d out=%q", code, out)
		}
	})
	t.Run("one second before nbf", func(t *testing.T) {
		code, out, _ := runCLI(t, "", "analyze", token, "--now", "2026-12-19T21:59:59Z")
		if code != 1 || !strings.Contains(out, "[MEDIUM] JWT-006 nbf-in-future") {
			t.Fatalf("code=%d out=%q", code, out)
		}
	})
}

func TestCLIAnalyzeUsageErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	token := cleanCLIToken()
	cases := []struct {
		name  string
		stdin string
		args  []string
		want  string
	}{
		{"no token", "", []string{"analyze"}, "required"},
		{"too many tokens", "", []string{"analyze", token, token}, "too many arguments"},
		{"token and file", "", []string{"analyze", token, "--file", missing}, "not both"},
		{"bad format", "", []string{"analyze", token, "--format", "xml"}, "unknown --format"},
		{"bad min severity", "", []string{"analyze", token, "--min-severity", "extreme"}, "unknown --min-severity"},
		{"bad now", "", []string{"analyze", token, "--now", "yesterday"}, "invalid --now"},
		{"missing file", "", []string{"analyze", "--file", missing}, "read token"},
		{"missing secret file", "", []string{"analyze", token, "--secret", missing}, "read wordlist"},
		{"unknown flag", "", []string{"analyze", "--bogus", token}, "flag provided but not defined"},
		{"invalid token", "", []string{"analyze", "not-a-token"}, "invalid token"},
		{"empty token argument", "", []string{"analyze", ""}, "token is empty"},
		{"blank token argument", "", []string{"analyze", "   "}, "token is empty"},
		{"empty stdin", "  \n", []string{"analyze", "-"}, "token is empty"},
		{"flag without value", "", []string{"analyze", "--now"}, "flag needs an argument"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(t, tc.stdin, tc.args...)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stdout=%q stderr=%q)", code, out, errOut)
			}
			if out != "" {
				t.Fatalf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr = %q, want it to contain %q", errOut, tc.want)
			}
		})
	}
}

func TestCLIAnalyzeExamples(t *testing.T) {
	cases := []struct {
		file     string
		wantCode int
		contains []string
	}{
		{"clean.jwt", 0, []string{"No findings.", "Risk score: 0/100 (none)"}},
		{"weak.jwt", 1, []string{"Risk score: 50/100 (high)", "[HIGH] JWT-002 weak-hmac-secret", "[HIGH] JWT-012 broad-scope"}},
		{"alg-none.jwt", 1, []string{"Risk score: 90/100 (critical)", "[CRITICAL] JWT-001 alg-none", "[HIGH] JWT-004 token-expired", "[HIGH] JWT-011 sensitive-claims"}},
		{"header-attack.jwt", 1, []string{"Risk score: 50/100 (high)", "[HIGH] JWT-009 kid-injection", "[HIGH] JWT-010 key-injection-header"}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			path := filepath.Join(examplesDir, tc.file)
			code, out, errOut := runCLI(t, "", "analyze", "--file", path, "--now", testNowStr)
			if code != tc.wantCode {
				t.Fatalf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, out, errOut)
			}
			if errOut != "" {
				t.Fatalf("stderr = %q", errOut)
			}
			for _, want := range tc.contains {
				if !strings.Contains(out, want) {
					t.Fatalf("stdout missing %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestCLIRulesText(t *testing.T) {
	code, out, errOut := runCLI(t, "", "rules")
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	rules := jwtlens.AllRules()
	if len(lines) != len(rules) {
		t.Fatalf("rules printed %d lines, want %d:\n%s", len(lines), len(rules), out)
	}
	for i, r := range rules {
		want := fmt.Sprintf("%-7s  %-8s  %-23s  %s", r.ID, r.Severity, r.Name, r.Title)
		if lines[i] != want {
			t.Fatalf("line %d = %q, want %q", i, lines[i], want)
		}
	}
	if !strings.Contains(out, "JWT-001  critical  alg-none") {
		t.Fatalf("stdout missing JWT-001:\n%s", out)
	}
}

func TestCLIRulesJSON(t *testing.T) {
	code, out, errOut := runCLI(t, "", "rules", "--format", "json")
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	var got []jwtlens.Rule
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(got, jwtlens.AllRules()) {
		t.Fatalf("rules JSON = %+v, want %+v", got, jwtlens.AllRules())
	}
}

func TestCLIRulesUsageErrors(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"rules", "extra"}, "takes no arguments"},
		{[]string{"rules", "--format", "xml"}, "unknown --format"},
		{[]string{"rules", "--bogus"}, "flag provided but not defined"},
	}
	for _, tc := range cases {
		code, out, errOut := runCLI(t, "", tc.args...)
		if code != 2 || out != "" || !strings.Contains(errOut, tc.want) {
			t.Fatalf("%v: code=%d out=%q err=%q, want code 2 and %q", tc.args, code, out, errOut, tc.want)
		}
	}
}

func TestCLICrackBuiltin(t *testing.T) {
	code, out, errOut := runCLI(t, "", "crack", weakCLIToken(), "--builtin")
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	want := "FOUND: secret \"secret\" (source: built-in wordlist, candidate #1, tried 1).\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestCLICrackBuiltinFlagBeforeToken(t *testing.T) {
	code, out, _ := runCLI(t, "", "crack", "--builtin", weakCLIToken())
	if code != 0 || !strings.HasPrefix(out, "FOUND: secret \"secret\"") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestCLICrackWordlist(t *testing.T) {
	list := writeTempFile(t, "words.txt", "# candidates\nalpha\nbeta\nsecret\nlast\n")
	code, out, errOut := runCLI(t, "", "crack", weakCLIToken(), "--wordlist", list)
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	want := "FOUND: secret \"secret\" (source: wordlist, candidate #3, tried 3).\n"
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestCLICrackWordlistAndBuiltin(t *testing.T) {
	list := writeTempFile(t, "words.txt", "alpha\nbeta\n")
	t.Run("falls through to builtin", func(t *testing.T) {
		code, out, errOut := runCLI(t, "", "crack", weakCLIToken(), "--wordlist", list, "--builtin")
		if code != 0 || errOut != "" {
			t.Fatalf("code=%d stderr=%q", code, errOut)
		}
		want := "FOUND: secret \"secret\" (source: built-in wordlist, candidate #1, tried 3).\n"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
	})
	t.Run("wordlist is tried first", func(t *testing.T) {
		list2 := writeTempFile(t, "words2.txt", "alpha\nsecret\n")
		code, out, _ := runCLI(t, "", "crack", weakCLIToken(), "--wordlist", list2, "--builtin")
		if code != 0 {
			t.Fatalf("code=%d", code)
		}
		want := "FOUND: secret \"secret\" (source: wordlist, candidate #2, tried 2).\n"
		if out != want {
			t.Fatalf("stdout = %q, want %q", out, want)
		}
	})
}

func TestCLICrackNotFound(t *testing.T) {
	code, out, errOut := runCLI(t, "", "crack", cleanCLIToken(), "--builtin")
	if code != 1 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	want := fmt.Sprintf("NOT FOUND: tried %d candidate(s).\n", len(jwtlens.BuiltinSecrets()))
	if out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
}

func TestCLICrackStdinAndBearer(t *testing.T) {
	code, out, errOut := runCLI(t, "Bearer "+weakCLIToken()+"\n", "crack", "-", "--builtin")
	if code != 0 || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	if !strings.HasPrefix(out, "FOUND: secret \"secret\"") {
		t.Fatalf("stdout = %q", out)
	}
}

func TestCLICrackUsageErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.txt")
	rs256 := cliB64(`{"alg":"RS256"}`) + "." + cliB64(cliValidPayload("")) + "." + cliB64("sig")
	noneToken := cliB64(`{"alg":"none"}`) + "." + cliB64(cliValidPayload("")) + "."
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no wordlist or builtin", []string{"crack", weakCLIToken()}, "--wordlist or --builtin is required"},
		{"no token", []string{"crack", "--builtin"}, "token or - (stdin) is required"},
		{"too many tokens", []string{"crack", weakCLIToken(), weakCLIToken(), "--builtin"}, "too many arguments"},
		{"invalid token", []string{"crack", "notatoken", "--builtin"}, "invalid token"},
		{"missing wordlist", []string{"crack", weakCLIToken(), "--wordlist", missing}, "read wordlist"},
		{"non-HMAC token", []string{"crack", rs256, "--builtin"}, "not an HMAC algorithm"},
		{"alg none token", []string{"crack", noneToken, "--builtin"}, "not an HMAC algorithm"},
		{"empty token", []string{"crack", "", "--builtin"}, "token is empty"},
		{"unknown flag", []string{"crack", weakCLIToken(), "--bogus", "--builtin"}, "flag provided but not defined"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCLI(t, "", tc.args...)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2 (stdout=%q stderr=%q)", code, out, errOut)
			}
			if out != "" {
				t.Fatalf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr = %q, want it to contain %q", errOut, tc.want)
			}
		})
	}
}

func TestSplitInterspersed(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		boolFlags map[string]bool
		wantFlags []string
		wantPos   []string
	}{
		{"flag after positional", []string{"tok", "--format", "json"}, nil, []string{"--format", "json"}, []string{"tok"}},
		{"flags before positional", []string{"--format", "json", "tok"}, nil, []string{"--format", "json"}, []string{"tok"}},
		{"equals form", []string{"tok", "--format=json"}, nil, []string{"--format=json"}, []string{"tok"}},
		{"bool flag does not take a value", []string{"tok", "--builtin", "other"}, map[string]bool{"builtin": true}, []string{"--builtin"}, []string{"tok", "other"}},
		{"value flag followed by bool", []string{"--wordlist", "f", "--builtin", "tok"}, map[string]bool{"builtin": true}, []string{"--wordlist", "f", "--builtin"}, []string{"tok"}},
		{"dash is positional", []string{"-", "--format", "json"}, nil, []string{"--format", "json"}, []string{"-"}},
		{"double dash ends flags", []string{"--format", "json", "--", "--token-like"}, nil, []string{"--format", "json"}, []string{"--token-like"}},
		{"value flag at end", []string{"tok", "--now"}, nil, []string{"--now"}, []string{"tok"}},
		{"no args", nil, nil, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flags, pos := splitInterspersed(tc.args, tc.boolFlags)
			if !reflect.DeepEqual(flags, tc.wantFlags) || !reflect.DeepEqual(pos, tc.wantPos) {
				t.Fatalf("splitInterspersed(%v) = %v, %v; want %v, %v", tc.args, flags, pos, tc.wantFlags, tc.wantPos)
			}
		})
	}
}

func TestCleanToken(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"tok", "tok"},
		{"  tok\n", "tok"},
		{"Bearer tok", "tok"},
		{"bearer   tok", "tok"},
		{"BEARER\ttok", "tok"},
		{"Bearer", "Bearer"},
		{"Basic tok", "Basic tok"},
		{"", ""},
		{"  \n ", ""},
		{"BearerBearer tok", "BearerBearer tok"},
	}
	for _, tc := range cases {
		if got := cleanToken(tc.in); got != tc.want {
			t.Errorf("cleanToken(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestReadWordlist(t *testing.T) {
	path := writeTempFile(t, "words.txt", "# comment\n\n  alpha  \r\nbeta\n#another\n\nlast")
	words, err := readWordlist(path)
	if err != nil {
		t.Fatalf("readWordlist: %v", err)
	}
	want := []string{"alpha", "beta", "last"}
	if !reflect.DeepEqual(words, want) {
		t.Fatalf("words = %v, want %v", words, want)
	}
	if _, err := readWordlist(filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Fatalf("readWordlist succeeded for a missing file")
	}
}
