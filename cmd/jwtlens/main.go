// Command jwtlens is an offline JWT security analyzer.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	jwtlens "github.com/Deelade/jwtlens"
)

const version = "0.1.0"

const usageText = `jwtlens - offline JWT security analyzer

Usage:
  jwtlens <command> [flags]

Commands:
  analyze   analyze a JWT and report security findings
  rules     list all detection rules
  crack     search a wordlist for the HMAC secret of a token
  version   print the version
  help      show this help

Run "jwtlens <command> --help" for command flags.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "analyze":
		return cmdAnalyze(args[1:], stdin, stdout, stderr)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "crack":
		return cmdCrack(args[1:], stdin, stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "jwtlens %s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: jwtlens %s [flags]\n", name)
		fs.PrintDefaults()
	}
	return fs
}

// parseFlags parses args into fs. It returns -1 on success, otherwise the
// process exit code: 0 for --help, 2 for a flag error.
func parseFlags(fs *flag.FlagSet, args []string) int {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	return -1
}

// splitInterspersed separates flags from positional arguments so that flags
// may come before or after a token (the standard flag package stops at the
// first non-flag argument). boolFlags names flags that take no value. "-" and
// everything after "--" are positional.
func splitInterspersed(args []string, boolFlags map[string]bool) (flags, pos []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") || boolFlags[name] {
			continue
		}
		if i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return flags, pos
}

// cleanToken removes surrounding white space and an optional "Bearer " prefix.
func cleanToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 6 && strings.EqualFold(s[:6], "bearer") && (s[6] == ' ' || s[6] == '\t') {
		s = strings.TrimSpace(s[6:])
	}
	return s
}

// readWordlist reads one candidate per line. Empty lines and lines that start
// with "#" are skipped.
func readWordlist(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read wordlist: %v", err)
	}
	var words []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words = append(words, line)
	}
	return words, nil
}

func readTokenInput(token string, filePath string, stdin io.Reader) (string, error) {
	switch {
	case filePath != "":
		var data []byte
		var err error
		if filePath == "-" {
			data, err = io.ReadAll(stdin)
		} else {
			data, err = os.ReadFile(filePath)
		}
		if err != nil {
			return "", fmt.Errorf("read token: %v", err)
		}
		token = string(data)
	case token == "-":
		data, err := io.ReadAll(stdin)
		if err != nil {
			return "", fmt.Errorf("read stdin: %v", err)
		}
		token = string(data)
	}
	token = cleanToken(token)
	if token == "" {
		return "", errors.New("token is empty")
	}
	return token, nil
}

func cmdAnalyze(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("analyze", stderr)
	format := fs.String("format", "text", "output format: text or json")
	minSeverity := fs.String("min-severity", "low", "lowest severity that sets exit code 1: low, medium, high or critical")
	nowStr := fs.String("now", "", "RFC3339 time for date checks (default: current UTC time)")
	secretPath := fs.String("secret", "", "extra wordlist file for the HMAC secret check")
	filePath := fs.String("file", "", `read the token from a file ("-" for stdin)`)
	flags, pos := splitInterspersed(args, nil)
	if code := parseFlags(fs, flags); code >= 0 {
		return code
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "analyze: unknown --format %q (want text or json)\n", *format)
		return 2
	}
	minSev, ok := jwtlens.ParseSeverity(*minSeverity)
	if !ok {
		fmt.Fprintf(stderr, "analyze: unknown --min-severity %q (want low, medium, high or critical)\n", *minSeverity)
		return 2
	}
	var now time.Time
	if *nowStr != "" {
		t, err := time.Parse(time.RFC3339, *nowStr)
		if err != nil {
			fmt.Fprintf(stderr, "analyze: invalid --now %q: want RFC3339, for example 2026-12-20T00:00:00Z\n", *nowStr)
			return 2
		}
		now = t.UTC()
	}
	var extra []string
	if *secretPath != "" {
		words, err := readWordlist(*secretPath)
		if err != nil {
			fmt.Fprintf(stderr, "analyze: %v\n", err)
			return 2
		}
		extra = words
	}
	if *filePath != "" && len(pos) > 0 {
		fmt.Fprintln(stderr, "analyze: give a token or --file, not both")
		return 2
	}
	if *filePath == "" && len(pos) == 0 {
		fmt.Fprintln(stderr, "analyze: a token, --file or - (stdin) is required")
		return 2
	}
	if len(pos) > 1 {
		fmt.Fprintf(stderr, "analyze: too many arguments (%d)\n", len(pos))
		return 2
	}
	raw := ""
	if len(pos) == 1 {
		raw = pos[0]
	}
	token, err := readTokenInput(raw, *filePath, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "analyze:", err)
		return 2
	}
	res, err := jwtlens.Analyze(token, jwtlens.Options{Now: now, ExtraSecrets: extra})
	if err != nil {
		fmt.Fprintln(stderr, "analyze: invalid token:", err)
		return 2
	}
	if *format == "json" {
		out, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, "analyze:", err)
			return 2
		}
		fmt.Fprintln(stdout, string(out))
	} else {
		fmt.Fprint(stdout, jwtlens.FormatText(res))
	}
	for _, f := range res.Findings {
		if jwtlens.AtLeast(f.Severity, minSev) {
			return 1
		}
	}
	return 0
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("rules", stderr)
	format := fs.String("format", "text", "output format: text or json")
	flags, pos := splitInterspersed(args, nil)
	if code := parseFlags(fs, flags); code >= 0 {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintln(stderr, "rules: takes no arguments")
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintf(stderr, "rules: unknown --format %q (want text or json)\n", *format)
		return 2
	}
	list := jwtlens.AllRules()
	if *format == "json" {
		out, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, "rules:", err)
			return 2
		}
		fmt.Fprintln(stdout, string(out))
		return 0
	}
	for _, r := range list {
		fmt.Fprintf(stdout, "%-7s  %-8s  %-23s  %s\n", r.ID, r.Severity, r.Name, r.Title)
	}
	return 0
}

func cmdCrack(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("crack", stderr)
	wordlistPath := fs.String("wordlist", "", "wordlist file (one candidate secret per line)")
	useBuiltin := fs.Bool("builtin", false, "also try the built-in wordlist")
	flags, pos := splitInterspersed(args, map[string]bool{"builtin": true})
	if code := parseFlags(fs, flags); code >= 0 {
		return code
	}
	if *wordlistPath == "" && !*useBuiltin {
		fmt.Fprintln(stderr, "crack: --wordlist or --builtin is required")
		return 2
	}
	if len(pos) == 0 {
		fmt.Fprintln(stderr, "crack: a token or - (stdin) is required")
		return 2
	}
	if len(pos) > 1 {
		fmt.Fprintf(stderr, "crack: too many arguments (%d)\n", len(pos))
		return 2
	}
	token, err := readTokenInput(pos[0], "", stdin)
	if err != nil {
		fmt.Fprintln(stderr, "crack:", err)
		return 2
	}
	var sources []jwtlens.SecretSource
	if *wordlistPath != "" {
		words, err := readWordlist(*wordlistPath)
		if err != nil {
			fmt.Fprintln(stderr, "crack:", err)
			return 2
		}
		sources = append(sources, jwtlens.SecretSource{Name: "wordlist", Words: words})
	}
	if *useBuiltin {
		sources = append(sources, jwtlens.SecretSource{Name: "built-in wordlist", Words: jwtlens.BuiltinSecrets()})
	}
	tok, err := jwtlens.Decode(token)
	if err != nil {
		fmt.Fprintln(stderr, "crack: invalid token:", err)
		return 2
	}
	res, err := jwtlens.CrackHMAC(tok, sources...)
	if err != nil {
		fmt.Fprintln(stderr, "crack:", err)
		return 2
	}
	if res.Found {
		fmt.Fprintf(stdout, "FOUND: secret %q (source: %s, candidate #%d, tried %d).\n", res.Secret, res.Source, res.Index, res.Tried)
		return 0
	}
	fmt.Fprintf(stdout, "NOT FOUND: tried %d candidate(s).\n", res.Tried)
	return 1
}
