// Package jwtlens decodes JSON Web Tokens (JWS compact serialization) and
// reports security findings. It is an offline analyzer: it never contacts the
// network and never verifies asymmetric signatures.
package jwtlens

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Token is a decoded JWT in JWS compact serialization (three dot-separated
// base64url parts).
type Token struct {
	Raw           string
	HeaderPart    string
	PayloadPart   string
	SignaturePart string
	// SigningInput is the bytes that are signed: "<header>.<payload>".
	SigningInput string
	Header       map[string]any
	Payload      map[string]any
	HeaderRaw    []byte
	PayloadRaw   []byte
	Signature    []byte
	// HeaderDuplicateKeys and PayloadDuplicateKeys list JSON paths
	// (dot-separated, with [n] for array elements) of keys that appear more
	// than once in the decoded JSON object. The lists are sorted.
	HeaderDuplicateKeys  []string
	PayloadDuplicateKeys []string
}

// Decode parses a JWT. Leading and trailing white space is ignored. The
// header and payload must be base64url-encoded JSON objects (without
// padding); the signature must be valid base64url and may be empty.
func Decode(raw string) (*Token, error) {
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("want 3 dot-separated parts (header.payload.signature), got %d", len(parts))
	}
	if parts[0] == "" {
		return nil, errors.New("header segment is empty")
	}
	if parts[1] == "" {
		return nil, errors.New("payload segment is empty")
	}
	headerRaw, err := decodeSegment("header", parts[0])
	if err != nil {
		return nil, err
	}
	payloadRaw, err := decodeSegment("payload", parts[1])
	if err != nil {
		return nil, err
	}
	sigRaw, err := decodeSegment("signature", parts[2])
	if err != nil {
		return nil, err
	}
	header, headerDups, err := decodeJSONObject("header", headerRaw)
	if err != nil {
		return nil, err
	}
	payload, payloadDups, err := decodeJSONObject("payload", payloadRaw)
	if err != nil {
		return nil, err
	}
	return &Token{
		Raw:                  raw,
		HeaderPart:           parts[0],
		PayloadPart:          parts[1],
		SignaturePart:        parts[2],
		SigningInput:         parts[0] + "." + parts[1],
		Header:               header,
		Payload:              payload,
		HeaderRaw:            headerRaw,
		PayloadRaw:           payloadRaw,
		Signature:            sigRaw,
		HeaderDuplicateKeys:  headerDups,
		PayloadDuplicateKeys: payloadDups,
	}, nil
}

func decodeSegment(segment, s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%s is not valid base64url: %v", segment, err)
	}
	return b, nil
}

func decodeJSONObject(segment string, data []byte) (map[string]any, []string, error) {
	dups, err := duplicateKeys(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s is not valid JSON: %v", segment, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, nil, fmt.Errorf("%s must be a JSON object: %v", segment, err)
	}
	if obj == nil {
		return nil, nil, fmt.Errorf("%s must be a JSON object", segment)
	}
	return obj, dups, nil
}

// duplicateKeys validates data as one JSON value and returns the sorted JSON
// paths of object keys that occur more than once.
func duplicateKeys(data []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	dup := make(map[string]struct{})
	if err := scanJSONValue(dec, "", dup); err != nil {
		return nil, err
	}
	tok, err := dec.Token()
	if err == nil {
		return nil, fmt.Errorf("unexpected data after top-level value: %v", tok)
	}
	if !errors.Is(err, io.EOF) {
		return nil, err
	}
	out := make([]string, 0, len(dup))
	for k := range dup {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func scanJSONValue(dec *json.Decoder, path string, dup map[string]struct{}) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := ktok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			child := key
			if path != "" {
				child = path + "." + key
			}
			if seen[key] {
				dup[child] = struct{}{}
			}
			seen[key] = true
			if err := scanJSONValue(dec, child, dup); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for i := 0; dec.More(); i++ {
			if err := scanJSONValue(dec, fmt.Sprintf("%s[%d]", path, i), dup); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	return nil
}
