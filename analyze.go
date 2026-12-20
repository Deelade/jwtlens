package jwtlens

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MaxTokenLifetime is the longest accepted time between now and "exp"
// (365 days). Rule JWT-005 fires above it.
const MaxTokenLifetime = 365 * 24 * time.Hour

// IatFutureSkew is how far "iat" may lie in the future before rule JWT-018
// fires.
const IatFutureSkew = 5 * time.Minute

// Options controls Analyze.
type Options struct {
	// Now is the reference time for exp, nbf and iat checks. The zero value
	// means time.Now().UTC().
	Now time.Time
	// ExtraSecrets is an optional list of candidate HMAC secrets (for
	// example from a user-supplied wordlist). They are checked before the
	// built-in wordlist by rule JWT-002.
	ExtraSecrets []string
}

// Finding is one rule hit.
type Finding struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

// Analysis is the result of analyzing one token.
type Analysis struct {
	Algorithm string         `json:"algorithm"`
	Header    map[string]any `json:"header"`
	Payload   map[string]any `json:"payload"`
	Findings  []Finding      `json:"findings"`
	Score     int            `json:"score"`
	Risk      string         `json:"risk"`
	Counts    map[string]int `json:"counts"`
}

// Analyze decodes raw and applies every rule. The returned error is non-nil
// only when the token cannot be decoded. Findings are sorted by severity
// (highest first), then by rule ID.
func Analyze(raw string, opts Options) (*Analysis, error) {
	tok, err := Decode(raw)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	a := &Analysis{
		Header:   tok.Header,
		Payload:  tok.Payload,
		Findings: []Finding{},
		Counts: map[string]int{
			SeverityCritical: 0,
			SeverityHigh:     0,
			SeverityMedium:   0,
			SeverityLow:      0,
		},
	}
	if alg, ok := tok.Header["alg"].(string); ok {
		a.Algorithm = alg
	}
	ev := &evaluator{tok: tok, now: now, extraSecrets: opts.ExtraSecrets}
	ev.run()
	a.Findings = ev.findings
	if a.Findings == nil {
		a.Findings = []Finding{}
	}
	sortFindings(a.Findings)
	for _, f := range a.Findings {
		if _, ok := a.Counts[f.Severity]; ok {
			a.Counts[f.Severity]++
		}
	}
	a.Score = scoreFindings(a.Findings)
	a.Risk = riskLabel(a.Score)
	return a, nil
}

type evaluator struct {
	tok          *Token
	now          time.Time
	extraSecrets []string
	findings     []Finding
}

func (e *evaluator) add(name, detail string) {
	r, ok := ruleByName(name)
	if !ok {
		return
	}
	e.findings = append(e.findings, Finding{
		ID:       r.ID,
		Name:     r.Name,
		Severity: r.Severity,
		Title:    r.Title,
		Detail:   detail,
	})
}

func (e *evaluator) run() {
	e.ruleAlgNone()
	e.ruleWeakHMACSecret()
	e.ruleMissingExp()
	e.ruleExpired()
	e.ruleExpTooFar()
	e.ruleNbfInFuture()
	e.ruleMissingIat()
	e.ruleMissingNbf()
	e.ruleKidInjection()
	e.ruleKeyInjectionHeader()
	e.ruleSensitiveClaims()
	e.ruleBroadScope()
	e.ruleDuplicateJSONKeys()
	e.ruleCriticalHeader()
	e.ruleAlgorithm()
	e.ruleMissingSignature()
	e.ruleNbfAfterExp()
	e.ruleIatInFuture()
}

// numericClaim reports the claim value, whether the claim is present, and
// whether it is a JSON number. A claim set to null counts as absent.
func numericClaim(obj map[string]any, key string) (val float64, present, numeric bool) {
	v, ok := obj[key]
	if !ok || v == nil {
		return 0, false, false
	}
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		if err != nil {
			return 0, true, false
		}
		return f, true, true
	case float64:
		return n, true, true
	}
	return 0, true, false
}

func unixTime(sec float64) time.Time {
	s, frac := math.Modf(sec)
	return time.Unix(int64(s), int64(math.Round(frac*1e9))).UTC()
}

func jsonKind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case json.Number, float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func joinQuoted(items []string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = strconv.Quote(s)
	}
	return strings.Join(q, ", ")
}

func (e *evaluator) ruleAlgNone() {
	alg, ok := e.tok.Header["alg"].(string)
	if ok && strings.EqualFold(alg, "none") {
		e.add("alg-none", fmt.Sprintf(`Header alg is %q: the token is unsigned and anyone can forge its payload.`, alg))
	}
}

func (e *evaluator) ruleWeakHMACSecret() {
	alg, _ := e.tok.Header["alg"].(string)
	if alg != "HS256" && alg != "HS384" && alg != "HS512" {
		return
	}
	if len(e.tok.Signature) == 0 {
		return
	}
	var sources []SecretSource
	if len(e.extraSecrets) > 0 {
		sources = append(sources, SecretSource{Name: "wordlist", Words: e.extraSecrets})
	}
	sources = append(sources, SecretSource{Name: "built-in wordlist", Words: builtinSecrets})
	res, err := CrackHMAC(e.tok, sources...)
	if err != nil || !res.Found {
		return
	}
	e.add("weak-hmac-secret", fmt.Sprintf("HMAC secret %q matches the signature (%s, candidate #%d).", res.Secret, res.Source, res.Index))
}

func (e *evaluator) ruleMissingExp() {
	raw, present := e.tok.Payload["exp"]
	if !present || raw == nil {
		e.add("missing-exp", `Token has no "exp" (expiration) claim and never expires.`)
		return
	}
	if _, _, numeric := numericClaim(e.tok.Payload, "exp"); !numeric {
		e.add("missing-exp", fmt.Sprintf(`"exp" claim is not a number (got %s).`, jsonKind(raw)))
	}
}

func (e *evaluator) ruleExpired() {
	v, present, numeric := numericClaim(e.tok.Payload, "exp")
	if !present || !numeric {
		return
	}
	exp := unixTime(v)
	if !e.now.Before(exp) {
		e.add("token-expired", fmt.Sprintf("exp is %s, %s before now.", exp.Format(time.RFC3339), e.now.Sub(exp)))
	}
}

func (e *evaluator) ruleExpTooFar() {
	v, present, numeric := numericClaim(e.tok.Payload, "exp")
	if !present || !numeric {
		return
	}
	exp := unixTime(v)
	if exp.After(e.now.Add(MaxTokenLifetime)) {
		days := exp.Sub(e.now).Hours() / 24
		e.add("exp-too-far", fmt.Sprintf("exp is %s, %.1f days after now (limit is 365 days).", exp.Format(time.RFC3339), days))
	}
}

func (e *evaluator) ruleNbfInFuture() {
	v, present, numeric := numericClaim(e.tok.Payload, "nbf")
	if !present || !numeric {
		return
	}
	nbf := unixTime(v)
	if nbf.After(e.now) {
		e.add("nbf-in-future", fmt.Sprintf("nbf is %s, valid in %s.", nbf.Format(time.RFC3339), nbf.Sub(e.now)))
	}
}

func (e *evaluator) ruleMissingIat() {
	raw, present := e.tok.Payload["iat"]
	if !present || raw == nil {
		e.add("missing-iat", `Token has no "iat" (issued at) claim.`)
		return
	}
	if _, _, numeric := numericClaim(e.tok.Payload, "iat"); !numeric {
		e.add("missing-iat", fmt.Sprintf(`"iat" claim is not a number (got %s).`, jsonKind(raw)))
	}
}

func (e *evaluator) ruleMissingNbf() {
	raw, present := e.tok.Payload["nbf"]
	if !present || raw == nil {
		e.add("missing-nbf", `Token has no "nbf" (not before) claim.`)
		return
	}
	if _, _, numeric := numericClaim(e.tok.Payload, "nbf"); !numeric {
		e.add("missing-nbf", fmt.Sprintf(`"nbf" claim is not a number (got %s).`, jsonKind(raw)))
	}
}

func (e *evaluator) ruleKidInjection() {
	v, present := e.tok.Header["kid"]
	if !present || v == nil {
		return
	}
	kid, ok := v.(string)
	if !ok {
		e.add("kid-injection", fmt.Sprintf(`Header "kid" is not a string (got %s).`, jsonKind(v)))
		return
	}
	var reasons []string
	if strings.Contains(kid, "..") {
		reasons = append(reasons, `path traversal ("..")`)
	}
	if strings.Contains(kid, "\\") {
		reasons = append(reasons, "backslash")
	}
	if strings.HasPrefix(kid, "/") && !strings.HasPrefix(kid, "//") {
		reasons = append(reasons, "absolute path")
	}
	if strings.ContainsRune(kid, 0) {
		reasons = append(reasons, "NUL byte")
	}
	for _, c := range []string{"'", `"`, ";", "|", "$", "`", "<", ">", "&", "\n", "\r"} {
		if strings.Contains(kid, c) {
			reasons = append(reasons, fmt.Sprintf("shell metacharacter %s", strconv.Quote(c)))
		}
	}
	if len(reasons) == 0 {
		return
	}
	e.add("kid-injection", fmt.Sprintf("kid %q contains %s.", kid, strings.Join(reasons, ", ")))
}

func (e *evaluator) ruleKeyInjectionHeader() {
	var parts []string
	for _, key := range []string{"jku", "x5u", "jwk"} {
		v, present := e.tok.Header[key]
		if !present || v == nil {
			continue
		}
		raw, err := json.Marshal(v)
		if err != nil {
			raw = []byte(fmt.Sprintf("%v", v))
		}
		parts = append(parts, fmt.Sprintf("%q=%s", key, string(raw)))
	}
	if len(parts) == 0 {
		return
	}
	e.add("key-injection-header", fmt.Sprintf("Header contains key reference(s) %s; a verifier that follows them may trust an attacker-controlled key.", strings.Join(parts, ", ")))
}

var sensitiveClaimWords = []string{
	"password", "passwd", "pwd", "secret", "apikey", "api_key", "private_key",
	"ssn", "social_security", "credit_card", "card_number", "email",
}

func (e *evaluator) ruleSensitiveClaims() {
	var hits []string
	for key := range e.tok.Payload {
		lower := strings.ToLower(key)
		for _, word := range sensitiveClaimWords {
			if strings.Contains(lower, word) {
				hits = append(hits, key)
				break
			}
		}
	}
	if len(hits) == 0 {
		return
	}
	sort.Strings(hits)
	e.add("sensitive-claims", fmt.Sprintf("Payload has sensitive claim(s): %s.", strings.Join(hits, ", ")))
}

var scopeClaims = []string{"scope", "scopes", "scp", "role", "roles", "permissions", "perms", "groups"}

func (e *evaluator) ruleBroadScope() {
	var hits []string
	seen := make(map[string]bool)
	for _, claim := range scopeClaims {
		v, present := e.tok.Payload[claim]
		if !present || v == nil {
			continue
		}
		for _, token := range claimTokens(v) {
			if !broadToken(token) {
				continue
			}
			entry := fmt.Sprintf("%s=%q", claim, token)
			if seen[entry] {
				continue
			}
			seen[entry] = true
			hits = append(hits, entry)
		}
	}
	if len(hits) == 0 {
		return
	}
	e.add("broad-scope", fmt.Sprintf("Broad grants found: %s.", strings.Join(hits, ", ")))
}

func claimTokens(v any) []string {
	var out []string
	switch t := v.(type) {
	case string:
		out = append(out, strings.Fields(t)...)
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, strings.Fields(s)...)
			}
		}
	}
	return out
}

func broadToken(token string) bool {
	if strings.Contains(token, "*") {
		return true
	}
	switch strings.ToLower(token) {
	case "admin", "administrator", "superuser", "root":
		return true
	}
	return false
}

func (e *evaluator) ruleDuplicateJSONKeys() {
	var hits []string
	for _, k := range e.tok.HeaderDuplicateKeys {
		hits = append(hits, "header."+k)
	}
	for _, k := range e.tok.PayloadDuplicateKeys {
		hits = append(hits, "payload."+k)
	}
	if len(hits) == 0 {
		return
	}
	e.add("duplicate-json-key", fmt.Sprintf("Duplicate JSON keys found: %s; different parsers may read different values.", strings.Join(hits, ", ")))
}

func (e *evaluator) ruleCriticalHeader() {
	v, present := e.tok.Header["crit"]
	if !present {
		return
	}
	const malformed = `"crit" header is malformed: want a non-empty array of strings.`
	arr, ok := v.([]any)
	if !ok || len(arr) == 0 {
		e.add("unsupported-crit", malformed)
		return
	}
	var missing, unknown []string
	seen := make(map[string]bool)
	for _, item := range arr {
		s, ok := item.(string)
		if !ok || s == "" {
			e.add("unsupported-crit", malformed)
			return
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		if _, defined := e.tok.Header[s]; !defined {
			missing = append(missing, s)
		} else {
			unknown = append(unknown, s)
		}
	}
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, fmt.Sprintf(`"crit" lists header(s) that are not defined: %s`, joinQuoted(missing)))
	}
	if len(unknown) > 0 {
		parts = append(parts, fmt.Sprintf(`"crit" requires unsupported extension(s): %s`, joinQuoted(unknown)))
	}
	if len(parts) == 0 {
		return
	}
	e.add("unsupported-crit", strings.Join(parts, "; ")+".")
}

var supportedAlgs = map[string]bool{
	"HS256": true, "HS384": true, "HS512": true,
	"RS256": true, "RS384": true, "RS512": true,
	"ES256": true, "ES384": true, "ES512": true,
	"PS256": true, "PS384": true, "PS512": true,
	"EdDSA": true,
}

func (e *evaluator) ruleAlgorithm() {
	v, present := e.tok.Header["alg"]
	if !present || v == nil {
		e.add("missing-or-unknown-alg", `Header has no "alg" (algorithm) field.`)
		return
	}
	alg, ok := v.(string)
	if !ok {
		e.add("missing-or-unknown-alg", fmt.Sprintf(`Header "alg" is not a string (got %s).`, jsonKind(v)))
		return
	}
	if strings.EqualFold(alg, "none") {
		return // reported by rule alg-none
	}
	if supportedAlgs[alg] {
		return
	}
	e.add("missing-or-unknown-alg", fmt.Sprintf("Header alg %q is not a supported JWS algorithm.", alg))
}

func (e *evaluator) ruleMissingSignature() {
	alg, ok := e.tok.Header["alg"].(string)
	if !ok || alg == "" || strings.EqualFold(alg, "none") {
		return
	}
	if len(e.tok.Signature) == 0 {
		e.add("missing-signature", fmt.Sprintf("Header alg is %q but the signature segment is empty.", alg))
	}
}

func (e *evaluator) ruleNbfAfterExp() {
	nbfV, nbfPresent, nbfNum := numericClaim(e.tok.Payload, "nbf")
	expV, expPresent, expNum := numericClaim(e.tok.Payload, "exp")
	if !nbfPresent || !nbfNum || !expPresent || !expNum {
		return
	}
	nbf, exp := unixTime(nbfV), unixTime(expV)
	if nbf.After(exp) {
		e.add("nbf-after-exp", fmt.Sprintf("nbf (%s) is after exp (%s): the token is never valid.", nbf.Format(time.RFC3339), exp.Format(time.RFC3339)))
	}
}

func (e *evaluator) ruleIatInFuture() {
	v, present, numeric := numericClaim(e.tok.Payload, "iat")
	if !present || !numeric {
		return
	}
	iat := unixTime(v)
	if iat.After(e.now.Add(IatFutureSkew)) {
		e.add("iat-in-future", fmt.Sprintf("iat is %s, %s after now.", iat.Format(time.RFC3339), iat.Sub(e.now)))
	}
}

func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, _ := SeverityRank(fs[i].Severity)
		rj, _ := SeverityRank(fs[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return fs[i].ID < fs[j].ID
	})
}

func scoreFindings(fs []Finding) int {
	total := 0
	for _, f := range fs {
		total += severityWeight(f.Severity)
	}
	if total > 100 {
		total = 100
	}
	return total
}
