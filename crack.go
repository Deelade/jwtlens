package jwtlens

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
)

// SecretSource is a named list of candidate HMAC secrets.
type SecretSource struct {
	Name  string
	Words []string
}

// CrackResult is the outcome of an offline HMAC secret search.
type CrackResult struct {
	Found  bool
	Secret string
	Source string
	Index  int // 1-based position of Secret in Source
	Tried  int // total candidates tested before the search stopped
}

// CrackHMAC tries every candidate secret in sources, in order, against the
// token's HMAC signature. It returns an error when the token does not use an
// HMAC algorithm (HS256, HS384 or HS512).
func CrackHMAC(tok *Token, sources ...SecretSource) (CrackResult, error) {
	if tok == nil {
		return CrackResult{}, errors.New("nil token")
	}
	alg, _ := tok.Header["alg"].(string)
	var newHash func() hash.Hash
	switch alg {
	case "HS256":
		newHash = sha256.New
	case "HS384":
		newHash = sha512.New384
	case "HS512":
		newHash = sha512.New
	case "":
		return CrackResult{}, errors.New("token has no HMAC algorithm")
	default:
		return CrackResult{}, fmt.Errorf("algorithm %q is not an HMAC algorithm (want HS256, HS384 or HS512)", alg)
	}
	tried := 0
	for _, src := range sources {
		for i, word := range src.Words {
			tried++
			mac := hmac.New(newHash, []byte(word))
			mac.Write([]byte(tok.SigningInput))
			if hmac.Equal(mac.Sum(nil), tok.Signature) {
				return CrackResult{Found: true, Secret: word, Source: src.Name, Index: i + 1, Tried: tried}, nil
			}
		}
	}
	return CrackResult{Found: false, Tried: tried}, nil
}
