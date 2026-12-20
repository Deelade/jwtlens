package jwtlens

import (
	"fmt"
	"strings"
)

// FormatText renders an Analysis as human-readable text. The output ends with
// a newline.
func FormatText(a *Analysis) string {
	var b strings.Builder
	alg := a.Algorithm
	if alg == "" {
		alg = "(missing)"
	}
	fmt.Fprintf(&b, "Algorithm: %s\n", alg)
	fmt.Fprintf(&b, "Risk score: %d/100 (%s)\n", a.Score, a.Risk)
	fmt.Fprintf(&b, "Findings: %d (critical %d, high %d, medium %d, low %d)\n",
		len(a.Findings),
		a.Counts[SeverityCritical],
		a.Counts[SeverityHigh],
		a.Counts[SeverityMedium],
		a.Counts[SeverityLow])
	if len(a.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
		return b.String()
	}
	for _, f := range a.Findings {
		fmt.Fprintf(&b, "\n[%s] %s %s - %s\n", strings.ToUpper(f.Severity), f.ID, f.Name, f.Title)
		fmt.Fprintf(&b, "  %s\n", f.Detail)
	}
	return b.String()
}
