# jwtlens

Offline JWT security analyzer in Go with a CLI and a library. Standard library only, no external dependencies, no network access.

`jwtlens` decodes a JSON Web Token (JWS compact serialization: header, payload, signature), applies 18 detection rules, and reports findings plus a 0-100 risk score in text or JSON. It also runs an offline HMAC secret check against a built-in list of 131 common weak secrets and optional custom wordlists.

Sample run:

```
$ jwtlens analyze "$(cat examples/weak.jwt)" --now 2026-12-20T00:00:00Z
Algorithm: HS256
Risk score: 50/100 (high)
Findings: 2 (critical 0, high 2, medium 0, low 0)

[HIGH] JWT-002 weak-hmac-secret - Weak HMAC secret found in dictionary
  HMAC secret "secret" matches the signature (built-in wordlist, candidate #1).

[HIGH] JWT-012 broad-scope - Overly broad scope or role
  Broad grants found: scope="admin".
```

## How it works

A JWT has three base64url parts separated by dots: header, payload and signature. `jwtlens`:

1. Splits the token and decodes all three parts with strict, unpadded base64url (non-canonical trailing bits are rejected).
2. Requires the header and payload to be JSON objects. It scans them with a streaming JSON token walker, so duplicate keys are found at any depth (nested objects and array elements too).
3. Runs every rule against the header, the payload, the signature bytes and the check time.
4. Sorts findings by severity (highest first), then by rule ID, and computes the risk score.

The check time is the current UTC time, or the time given with `--now` (RFC3339). Use `--now` for reproducible results and tests.

`jwtlens` is a static analyzer. It does not verify RSA, ECDSA, RSA-PSS or EdDSA signatures and does not fetch keys. The only cryptographic check is HMAC: each candidate secret is used to compute the signature over `<header>.<payload>` with the hash for the token's algorithm (HS256, HS384 or HS512), and the result is compared with the token signature in constant time.

### Detection rules

| ID | Name | Severity | What it detects |
| --- | --- | --- | --- |
| JWT-001 | alg-none | critical | Header `alg` is `none` (any case): the token is unsigned. |
| JWT-002 | weak-hmac-secret | high | HS256/HS384/HS512 signature matches a candidate secret from the extra wordlist or the built-in list (131 words, checked in that order). |
| JWT-003 | missing-exp | medium | No `exp` claim, or `exp` is not a number. |
| JWT-004 | token-expired | high | `exp` is at or before the check time. |
| JWT-005 | exp-too-far | medium | `exp` is more than 365 days after the check time. |
| JWT-006 | nbf-in-future | medium | `nbf` is after the check time. |
| JWT-007 | missing-iat | low | No `iat` claim, or `iat` is not a number. |
| JWT-008 | missing-nbf | low | No `nbf` claim, or `nbf` is not a number. |
| JWT-009 | kid-injection | high | `kid` is not a string, or contains `..`, a backslash, a leading `/`, a NUL byte, or shell metacharacters (single or double quote, semicolon, pipe, `$`, backtick, `<`, `>`, `&`, newline, carriage return). |
| JWT-010 | key-injection-header | high | Header has a `jku`, `x5u` or `jwk` entry (remote or embedded key reference). |
| JWT-011 | sensitive-claims | high | A top-level payload claim name contains password, passwd, pwd, secret, apikey, api_key, private_key, ssn, social_security, credit_card, card_number or email. |
| JWT-012 | broad-scope | high | `scope`, `scopes`, `scp`, `role`, `roles`, `permissions`, `perms` or `groups` contains a token with `*`, or the token admin, administrator, superuser or root (case-insensitive). |
| JWT-013 | duplicate-json-key | medium | A JSON object key appears more than once in the header or payload. |
| JWT-014 | unsupported-crit | medium | `crit` header is malformed, lists a header that is not defined, or requires an extension `jwtlens` does not understand. |
| JWT-015 | missing-or-unknown-alg | high | `alg` is missing, not a string, or not one of HS256/384/512, RS256/384/512, ES256/384/512, PS256/384/512, EdDSA. |
| JWT-016 | missing-signature | critical | `alg` is set (and not `none`) but the signature part is empty. |
| JWT-017 | nbf-after-exp | high | `nbf` is later than `exp`: the token is never valid. |
| JWT-018 | iat-in-future | medium | `iat` is more than 5 minutes after the check time. |

### Risk score

Each finding adds a weight: critical 40, high 25, medium 10, low 3. The sum is capped at 100.

| Score | Label |
| --- | --- |
| 0 | none |
| 1-24 | low |
| 25-49 | medium |
| 50-74 | high |
| 75-100 | critical |

## Build

```sh
go build -o jwtlens ./cmd/jwtlens
```

Requires Go 1.22 or newer. Tested locally with Go 1.27.5 on linux/amd64; CI runs Go 1.23 and 1.24.

## CLI usage

```
jwtlens analyze <token | -> [flags]
jwtlens rules [--format text|json]
jwtlens crack <token | -> (--wordlist file | --builtin)
jwtlens version
```

`analyze` flags:

| Flag | Meaning |
| --- | --- |
| `--file path` | Read the token from a file (`-` reads stdin). |
| `--format text\|json` | Output format (default `text`). |
| `--min-severity low\|medium\|high\|critical` | Lowest severity that makes `analyze` exit 1 (default `low`). The report is always printed in full. |
| `--now RFC3339` | Reference time for `exp`, `nbf` and `iat` checks (default: current UTC time). |
| `--secret path` | Extra wordlist for the HMAC check, one candidate per line, checked before the built-in list. |

Flags may come before or after the token. Leading and trailing white space and an optional `Bearer ` prefix are ignored. Wordlist lines are trimmed; empty lines and lines starting with `#` are skipped.

`crack` tries the `--wordlist` file first, then the built-in list when `--builtin` is given. At least one of the two is required. It works only for HS256, HS384 and HS512 tokens.

Exit codes:

| Command | 0 | 1 | 2 |
| --- | --- | --- | --- |
| `analyze` | No finding at or above `--min-severity` | At least one finding at or above `--min-severity` | Usage, input or file error (bad flag, bad token, missing file) |
| `rules` | Rules printed | - | Usage error |
| `crack` | Secret found | No candidate matched | Usage error or token is not HMAC |
| `version` | Version printed | - | - |

### Demo

Output captured from a real run, using the sample tokens in `examples/`:

```
$ ./jwtlens version
jwtlens 0.1.0
$ ./jwtlens rules | head -3
JWT-001  critical  alg-none                 Algorithm "none" allows unsigned tokens
JWT-002  high      weak-hmac-secret         Weak HMAC secret found in dictionary
JWT-003  medium    missing-exp              Missing or invalid "exp" claim
$ ./jwtlens analyze "$(cat examples/clean.jwt)" --now 2026-12-20T00:00:00Z
Algorithm: HS256
Risk score: 0/100 (none)
Findings: 0 (critical 0, high 0, medium 0, low 0)

No findings.
$ echo $?
0
$ ./jwtlens analyze "$(cat examples/weak.jwt)" --now 2026-12-20T00:00:00Z
Algorithm: HS256
Risk score: 50/100 (high)
Findings: 2 (critical 0, high 2, medium 0, low 0)

[HIGH] JWT-002 weak-hmac-secret - Weak HMAC secret found in dictionary
  HMAC secret "secret" matches the signature (built-in wordlist, candidate #1).

[HIGH] JWT-012 broad-scope - Overly broad scope or role
  Broad grants found: scope="admin".
$ echo $?
1
$ ./jwtlens analyze "$(cat examples/alg-none.jwt)" --now 2026-12-20T00:00:00Z
Algorithm: none
Risk score: 90/100 (critical)
Findings: 3 (critical 1, high 2, medium 0, low 0)

[CRITICAL] JWT-001 alg-none - Algorithm "none" allows unsigned tokens
  Header alg is "none": the token is unsigned and anyone can forge its payload.

[HIGH] JWT-004 token-expired - Token has expired
  exp is 2026-12-19T23:00:00Z, 1h0m0s before now.

[HIGH] JWT-011 sensitive-claims - Sensitive data in token payload
  Payload has sensitive claim(s): email.
$ echo $?
1
$ ./jwtlens analyze "$(cat examples/header-attack.jwt)" --now 2026-12-20T00:00:00Z
Algorithm: RS256
Risk score: 50/100 (high)
Findings: 2 (critical 0, high 2, medium 0, low 0)

[HIGH] JWT-009 kid-injection - Suspicious "kid" header value
  kid "../../../../dev/null" contains path traversal ("..").

[HIGH] JWT-010 key-injection-header - Remote or embedded key in token header
  Header contains key reference(s) "jku"="http://attacker.example/jwks.json"; a verifier that follows them may trust an attacker-controlled key.
$ echo $?
1
```

JSON output for the weak token:

```
$ ./jwtlens analyze "$(cat examples/weak.jwt)" --now 2026-12-20T00:00:00Z --format json
{
  "algorithm": "HS256",
  "header": {
    "alg": "HS256",
    "typ": "JWT"
  },
  "payload": {
    "exp": 1797728400,
    "iat": 1797721200,
    "nbf": 1797721200,
    "scope": "read write admin",
    "sub": "svc-batch"
  },
  "findings": [
    {
      "id": "JWT-002",
      "name": "weak-hmac-secret",
      "severity": "high",
      "title": "Weak HMAC secret found in dictionary",
      "detail": "HMAC secret \"secret\" matches the signature (built-in wordlist, candidate #1)."
    },
    {
      "id": "JWT-012",
      "name": "broad-scope",
      "severity": "high",
      "title": "Overly broad scope or role",
      "detail": "Broad grants found: scope=\"admin\"."
    }
  ],
  "score": 50,
  "risk": "high",
  "counts": {
    "critical": 0,
    "high": 2,
    "low": 0,
    "medium": 0
  }
}
```

The threshold only changes the exit code; the findings are always printed:

```
$ ./jwtlens analyze "$(cat examples/weak.jwt)" --now 2026-12-20T00:00:00Z --min-severity critical > /dev/null
$ echo $?
0
```

Offline HMAC secret search:

```
$ ./jwtlens crack "$(cat examples/weak.jwt)" --builtin
FOUND: secret "secret" (source: built-in wordlist, candidate #1, tried 1).
$ echo $?
0
$ ./jwtlens crack "$(cat examples/weak.jwt)" --wordlist examples/wordlist.txt
FOUND: secret "secret" (source: wordlist, candidate #3, tried 3).
$ echo $?
0
$ ./jwtlens crack "$(cat examples/clean.jwt)" --builtin
NOT FOUND: tried 131 candidate(s).
$ echo $?
1
```

## Examples

`examples/` holds four sample tokens and a short wordlist. All tokens use fixed timestamps around 2026-12-20 and public sample secrets, so they are safe to share and reproduce with `--now 2026-12-20T00:00:00Z`.

| File | Content | Expected result |
| --- | --- | --- |
| `clean.jwt` | HS256, safe `kid`, valid `iss`/`aud`/`iat`/`nbf`/`exp`, secret not in any list | No findings, exit 0 |
| `weak.jwt` | HS256 signed with `secret`, `scope` = `read write admin` | JWT-002, JWT-012, exit 1 |
| `alg-none.jwt` | `alg` = `none`, empty signature, expired, `email` claim | JWT-001, JWT-004, JWT-011, exit 1 |
| `header-attack.jwt` | RS256, `kid` = `../../../../dev/null`, `jku` = `http://attacker.example/jwks.json` | JWT-009, JWT-010, exit 1 |
| `wordlist.txt` | 10 sample words, with a comment line | `crack` finds `secret` at candidate #3 |

## Library example

```go
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	jwtlens "github.com/Deelade/jwtlens"
)

func main() {
	res, err := jwtlens.Analyze(os.Args[1], jwtlens.Options{
		Now:          time.Now().UTC(), // or a fixed time for reproducible results
		ExtraSecrets: []string{"my-custom-candidate"},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid token:", err)
		os.Exit(2)
	}
	fmt.Print(jwtlens.FormatText(res))
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
```

Key API: `Decode`, `Analyze`, `FormatText`, `AllRules`, `CrackHMAC`, `BuiltinSecrets`, `ParseSeverity`, `AtLeast`; types `Token`, `Analysis`, `Finding`, `Rule`, `Options`, `SecretSource`, `CrackResult`; constants `MaxTokenLifetime` (365 days) and `IatFutureSkew` (5 minutes).

## Tests

```sh
go vet ./...
go test -race ./...
```

99 test functions (341 runs including subtests). Table-driven cases cover every rule (positive, negative and boundary), decode and base64url errors, duplicate-key scanning in nested objects and arrays, secret-search order and per-algorithm hashing, every CLI flag and exit code, and the four sample tokens. Statement coverage: 97.0% for the `jwtlens` package, 96.9% for `cmd/jwtlens`.

## Limitations

- Offline analyzer: RSA, ECDSA, RSA-PSS and EdDSA signatures are not verified, because no keys are loaded. No findings is not proof that a signature is valid.
- The HMAC check is a dictionary search. It only finds secrets that are in the extra wordlist or the built-in 131-word list.
- Only JWS compact serialization (three parts) is supported; JWE (five parts) is rejected as an invalid structure.
- JWT-011 and JWT-012 look at top-level claims only, and JWT-012 checks the fixed claim names listed above.
- JWT-011 uses substring matching on claim names, so for example `email_verified` triggers it.
- `alg` comparison for the supported-algorithm list is case-sensitive; `none` is matched case-insensitively.
- The 365-day lifetime limit and the 5-minute `iat` skew are constants; change them in code and rebuild.
- No revocation checks, issuer or audience validation, or JWKS fetching by design. This is a small, auditable analyzer, not a full identity library.
