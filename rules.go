package jwtlens

import "strings"

// Severity levels, from lowest to highest.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Rule describes one detection rule.
type Rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

var rules = []Rule{
	{ID: "JWT-001", Name: "alg-none", Severity: SeverityCritical, Title: `Algorithm "none" allows unsigned tokens`},
	{ID: "JWT-002", Name: "weak-hmac-secret", Severity: SeverityHigh, Title: "Weak HMAC secret found in dictionary"},
	{ID: "JWT-003", Name: "missing-exp", Severity: SeverityMedium, Title: `Missing or invalid "exp" claim`},
	{ID: "JWT-004", Name: "token-expired", Severity: SeverityHigh, Title: "Token has expired"},
	{ID: "JWT-005", Name: "exp-too-far", Severity: SeverityMedium, Title: "Token lifetime is longer than 365 days"},
	{ID: "JWT-006", Name: "nbf-in-future", Severity: SeverityMedium, Title: `Token is not valid yet ("nbf" is in the future)`},
	{ID: "JWT-007", Name: "missing-iat", Severity: SeverityLow, Title: `Missing or invalid "iat" claim`},
	{ID: "JWT-008", Name: "missing-nbf", Severity: SeverityLow, Title: `Missing or invalid "nbf" claim`},
	{ID: "JWT-009", Name: "kid-injection", Severity: SeverityHigh, Title: `Suspicious "kid" header value`},
	{ID: "JWT-010", Name: "key-injection-header", Severity: SeverityHigh, Title: "Remote or embedded key in token header"},
	{ID: "JWT-011", Name: "sensitive-claims", Severity: SeverityHigh, Title: "Sensitive data in token payload"},
	{ID: "JWT-012", Name: "broad-scope", Severity: SeverityHigh, Title: "Overly broad scope or role"},
	{ID: "JWT-013", Name: "duplicate-json-key", Severity: SeverityMedium, Title: "Duplicate JSON key in token"},
	{ID: "JWT-014", Name: "unsupported-crit", Severity: SeverityMedium, Title: `Unsupported "crit" header extension`},
	{ID: "JWT-015", Name: "missing-or-unknown-alg", Severity: SeverityHigh, Title: `Missing or unknown "alg" header`},
	{ID: "JWT-016", Name: "missing-signature", Severity: SeverityCritical, Title: "Missing signature for signed algorithm"},
	{ID: "JWT-017", Name: "nbf-after-exp", Severity: SeverityHigh, Title: `"nbf" is after "exp"`},
	{ID: "JWT-018", Name: "iat-in-future", Severity: SeverityMedium, Title: `"iat" is in the future`},
}

// AllRules returns a copy of the rule catalog, ordered by rule ID.
func AllRules() []Rule {
	out := make([]Rule, len(rules))
	copy(out, rules)
	return out
}

func ruleByName(name string) (Rule, bool) {
	for _, r := range rules {
		if r.Name == name {
			return r, true
		}
	}
	return Rule{}, false
}

// SeverityRank returns the rank of a severity name (low=0, medium=1, high=2,
// critical=3) and whether the name is valid. Case is ignored.
func SeverityRank(sev string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case SeverityLow:
		return 0, true
	case SeverityMedium:
		return 1, true
	case SeverityHigh:
		return 2, true
	case SeverityCritical:
		return 3, true
	}
	return 0, false
}

// ParseSeverity normalizes a severity name and reports whether it is valid.
func ParseSeverity(sev string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(sev))
	if _, ok := SeverityRank(s); !ok {
		return "", false
	}
	return s, true
}

// AtLeast reports whether severity sev is at or above minimum. Unknown
// values never match.
func AtLeast(sev, minimum string) bool {
	rs, ok := SeverityRank(sev)
	if !ok {
		return false
	}
	rm, ok := SeverityRank(minimum)
	if !ok {
		return false
	}
	return rs >= rm
}

const (
	weightLow      = 3
	weightMedium   = 10
	weightHigh     = 25
	weightCritical = 40
)

func severityWeight(sev string) int {
	switch strings.ToLower(sev) {
	case SeverityLow:
		return weightLow
	case SeverityMedium:
		return weightMedium
	case SeverityHigh:
		return weightHigh
	case SeverityCritical:
		return weightCritical
	}
	return 0
}

// riskLabel maps a 0-100 risk score to a label.
func riskLabel(score int) string {
	switch {
	case score <= 0:
		return "none"
	case score < 25:
		return "low"
	case score < 50:
		return "medium"
	case score < 75:
		return "high"
	default:
		return "critical"
	}
}
