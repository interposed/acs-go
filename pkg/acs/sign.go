package acs

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf16"
)

// Envelope signatures, ACS-Core baseline: HMAC-SHA256 over the JCS
// canonicalization (RFC 8785) of the envelope with the signature field removed
// (Specification 10). The asymmetric and PQC algorithms (ECDSA, RSA-PSS,
// ML-DSA, SLH-DSA and hybrids) are the ACS-Crypto profile and are not
// implemented here yet; a signature naming one of them fails verification
// closed rather than being skipped.
//
// Canonicalization subset: this implementation refuses an envelope containing a
// non-integer JSON number. The v0.1 envelope surface is strings, integers,
// booleans and null; refusing floats is fail-closed, where an incorrect ES6
// float serialization would be a silent signature bypass.

const AlgorithmHMACSHA256 = "HMAC-SHA256"

// ErrNoSignature reports an envelope that carries no signature field. Callers
// decide whether that is acceptable (RequireSignature).
var ErrNoSignature = errors.New("acs: envelope has no signature")

// HMACKeys maps a key_id (the deployment-chosen opaque label from the
// signature's key_id field) to its shared secret.
type HMACKeys map[string][]byte

// VerifyEnvelopeHMAC verifies the signature on a raw request envelope exactly
// as received. It parses raw, extracts params.signature, removes it, JCS-
// canonicalizes the remainder, and compares the HMAC-SHA256 under the key_id's
// secret in constant time. It returns ErrNoSignature when no signature is
// present, and a non-nil error for an unknown key_id, an algorithm other than
// the HMAC baseline, a canonicalization refusal, or a mismatch.
func VerifyEnvelopeHMAC(raw []byte, keys HMACKeys) error {
	es, err := parseSignedEnvelope(raw)
	if err != nil {
		return err
	}
	if es.alg != AlgorithmHMACSHA256 {
		return fmt.Errorf("acs: unsupported signature algorithm %q (HMAC baseline only)", es.alg)
	}
	return verifyHMAC(es, keys)
}

// envelopeSig is a parsed, canonicalized signed envelope: the signature's
// fields plus the exact signing input (the JCS canonicalization of the raw
// bytes as received, with the signature removed).
type envelopeSig struct {
	alg   string
	keyID string
	value []byte // decoded signature bytes
	canon []byte // the signing input
}

// parseSignedEnvelope extracts and decodes the signature from a raw envelope
// and computes the signing input. It returns ErrNoSignature when no signature
// field is present.
func parseSignedEnvelope(raw []byte) (*envelopeSig, error) {
	var env map[string]any
	if err := decodeStrict(raw, &env); err != nil {
		return nil, fmt.Errorf("acs: parse envelope: %w", err)
	}
	params, _ := env["params"].(map[string]any)
	if params == nil {
		return nil, errors.New("acs: envelope has no params")
	}
	sigAny, ok := params["signature"]
	if !ok {
		return nil, ErrNoSignature
	}
	sig, _ := sigAny.(map[string]any)
	if sig == nil {
		return nil, errors.New("acs: signature is not an object")
	}
	es := &envelopeSig{}
	es.alg, _ = sig["algorithm"].(string)
	es.keyID, _ = sig["key_id"].(string)
	val, _ := sig["value"].(string)
	var err error
	es.value, err = base64.StdEncoding.DecodeString(val)
	if err != nil {
		return nil, fmt.Errorf("acs: signature value is not base64: %w", err)
	}
	delete(params, "signature")
	if es.canon, err = canonicalize(env); err != nil {
		return nil, fmt.Errorf("acs: canonicalize: %w", err)
	}
	return es, nil
}

// verifyHMAC checks an HMAC-SHA256 signature in constant time.
func verifyHMAC(es *envelopeSig, keys HMACKeys) error {
	secret, ok := keys[es.keyID]
	if !ok {
		return fmt.Errorf("acs: unknown signature key_id %q", es.keyID)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(es.canon)
	if !hmac.Equal(mac.Sum(nil), es.value) {
		return errors.New("acs: envelope signature mismatch")
	}
	return nil
}

// SignRequest signs req with the HMAC baseline under (keyID, secret) and
// returns the exact body bytes to send. The returned bytes are what was
// signed-over plus the signature field, so a receiver canonicalizing them with
// the signature removed reproduces the signing input.
func SignRequest(req *Request, keyID string, secret []byte) ([]byte, error) {
	canon, err := signingInput(req)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(canon)
	req.Params.Signature = &Signature{
		Algorithm: AlgorithmHMACSHA256,
		Value:     base64.StdEncoding.EncodeToString(mac.Sum(nil)),
		KeyID:     keyID,
	}
	return json.Marshal(req)
}

// signingInput strips any signature from req and returns the JCS
// canonicalization of its JSON form: the exact bytes a signature covers.
func signingInput(req *Request) ([]byte, error) {
	req.Params.Signature = nil
	unsigned, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	var env map[string]any
	if err := decodeStrict(unsigned, &env); err != nil {
		return nil, err
	}
	canon, err := canonicalize(env)
	if err != nil {
		return nil, fmt.Errorf("acs: canonicalize: %w", err)
	}
	return canon, nil
}

// decodeStrict decodes JSON preserving number text (json.Number), so integers
// pass through untouched and floats are detected rather than mangled.
func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// Refuse trailing content. Decode stops at the end of the first JSON
	// value, so without this check a verifier would report a whole byte slice
	// authentic while the signature covered only its leading value - a silent
	// partial-coverage break of the "exactly as received" contract (audit
	// finding run-5 acs-go:sign:verifyenvelope-ignores-trailing-bytes).
	// More() is NOT the right probe: it answers false when the next byte is a
	// closing } or ] token, so closer-prefixed trailers slipped through
	// (run-6 finding acs-go:sign:decodestrict-more-accepts-trailing-closer-
	// bytes). A second Decode must answer io.EOF - anything else, a value or
	// a syntax error alike, is trailing content and is refused.
	var trailer any
	if err := dec.Decode(&trailer); !errors.Is(err, io.EOF) {
		return fmt.Errorf("trailing data after the envelope; the signature would not cover it")
	}
	return nil
}

// canonicalize emits the RFC 8785 (JCS) serialization of v, with the
// non-integer-number refusal documented above.
func canonicalize(v any) ([]byte, error) {
	var b strings.Builder
	if err := canonValue(&b, v); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func canonValue(b *strings.Builder, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		return canonNumber(b, t)
	case string:
		canonString(b, t)
	case []any:
		b.WriteByte('[')
		for i, el := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canonValue(b, el); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		// RFC 8785: keys sort by their UTF-16 code units, which differs from
		// UTF-8 byte order for code points above the BMP.
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			canonString(b, k)
			b.WriteByte(':')
			if err := canonValue(b, t[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value of type %T", v)
	}
	return nil
}

// canonNumber emits an integer as its canonical JSON form and refuses anything
// else (the documented fail-closed subset). JSON already forbids leading zeros
// and a bare plus; the only normalization needed is -0 -> 0.
func canonNumber(b *strings.Builder, n json.Number) error {
	s := n.String()
	if strings.ContainsAny(s, ".eE") {
		return fmt.Errorf("non-integer number %q refused by the JCS subset (fail-closed)", s)
	}
	if s == "-0" {
		s = "0"
	}
	b.WriteString(s)
	return nil
}

// canonString emits the JCS string serialization: the two-character escapes for
// the characters that have them, \u00xx (lowercase hex) for other control
// characters, everything else as literal UTF-8.
func canonString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// lessUTF16 reports whether a sorts before b by UTF-16 code units.
func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
