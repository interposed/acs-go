package acs

// ACS-Crypto, the classical half. The published v0.1.0 request-envelope schema
// enumerates the signature algorithms: HMAC-SHA256 (the ACS-Core baseline,
// sign.go), ECDSA-P256, RSA-PSS-SHA256, the PQC family (ML-DSA-44/65/87,
// SLH-DSA-128s/128f) and two hybrids (ML-DSA-65+ECDSA-P256,
// ML-DSA-65+RSA-PSS-SHA256). This file implements the two classical
// asymmetric algorithms with the standard library.
//
// The PQC and hybrid algorithms are recognized by name and refused with an
// explicit error: Go's standard library has no ML-DSA or SLH-DSA signatures
// yet (crypto/mlkem is a KEM), and this package is deliberately stdlib-only.
// They verify fail-closed, never skipped.
//
// Encoding note: the schema fixes the algorithm names and the base64 value
// but not the signature byte encodings. This implementation uses the
// conventional ones - ASN.1 DER for ECDSA-P256 (over the SHA-256 digest of
// the JCS signing input) and RSASSA-PSS with SHA-256 and salt length equal to
// the hash length for RSA-PSS-SHA256 - pending the specification prose
// (Specification 8.6) stating them. If the spec lands on different encodings,
// interop fails loudly at verification, never silently.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Signature algorithm identifiers from the published v0.1.0 envelope schema.
const (
	AlgorithmECDSAP256    = "ECDSA-P256"
	AlgorithmRSAPSSSHA256 = "RSA-PSS-SHA256"
)

// pqcAlgorithms are the schema's PQC and hybrid identifiers: recognized,
// refused with an explicit error until the standard library carries them.
var pqcAlgorithms = map[string]bool{
	"ML-DSA-44": true, "ML-DSA-65": true, "ML-DSA-87": true,
	"SLH-DSA-128s": true, "SLH-DSA-128f": true,
	"ML-DSA-65+ECDSA-P256": true, "ML-DSA-65+RSA-PSS-SHA256": true,
}

// VerificationKeys maps a key_id to the public key it names: *ecdsa.PublicKey
// (P-256) for ECDSA-P256, *rsa.PublicKey for RSA-PSS-SHA256.
type VerificationKeys map[string]crypto.PublicKey

// VerifyEnvelope verifies the signature on a raw request envelope exactly as
// received, dispatching on the signature's algorithm: HMAC-SHA256 against
// hmacKeys, the classical asymmetric algorithms against pubKeys. It returns
// ErrNoSignature when no signature is present and a non-nil error for an
// unknown key_id, an unimplemented or unknown algorithm, a key of the wrong
// type or curve, a canonicalization refusal, or a mismatch.
func VerifyEnvelope(raw []byte, hmacKeys HMACKeys, pubKeys VerificationKeys) error {
	es, err := parseSignedEnvelope(raw)
	if err != nil {
		return err
	}
	switch es.alg {
	case AlgorithmHMACSHA256:
		return verifyHMAC(es, hmacKeys)
	case AlgorithmECDSAP256:
		pub, err := publicKey[*ecdsa.PublicKey](pubKeys, es.keyID)
		if err != nil {
			return err
		}
		if pub.Curve != elliptic.P256() {
			return fmt.Errorf("acs: key_id %q is ECDSA but not P-256", es.keyID)
		}
		digest := sha256.Sum256(es.canon)
		if !ecdsa.VerifyASN1(pub, digest[:], es.value) {
			return errors.New("acs: envelope signature mismatch")
		}
		return nil
	case AlgorithmRSAPSSSHA256:
		pub, err := publicKey[*rsa.PublicKey](pubKeys, es.keyID)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(es.canon)
		if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], es.value,
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
			return errors.New("acs: envelope signature mismatch")
		}
		return nil
	default:
		if pqcAlgorithms[es.alg] {
			return fmt.Errorf("acs: signature algorithm %q is in the ACS enum but not implemented here (no standard-library PQC signatures yet); refused fail-closed", es.alg)
		}
		return fmt.Errorf("acs: unknown signature algorithm %q", es.alg)
	}
}

// publicKey resolves keyID in keys to the concrete key type the algorithm
// needs, failing on an unknown id or a key of another type.
func publicKey[K crypto.PublicKey](keys VerificationKeys, keyID string) (K, error) {
	var zero K
	k, ok := keys[keyID]
	if !ok {
		return zero, fmt.Errorf("acs: unknown signature key_id %q", keyID)
	}
	typed, ok := k.(K)
	if !ok {
		return zero, fmt.Errorf("acs: key_id %q holds a %T, which does not match the signature's algorithm", keyID, k)
	}
	return typed, nil
}

// SignRequestWith signs req under an asymmetric private key and returns the
// exact body bytes to send. The algorithm follows the key type: a P-256
// *ecdsa.PrivateKey signs ECDSA-P256, an *rsa.PrivateKey signs
// RSA-PSS-SHA256. Any other key (another curve included) is refused: the
// schema enumerates exactly these classical algorithms.
func SignRequestWith(req *Request, keyID string, key crypto.Signer) ([]byte, error) {
	canon, err := signingInput(req)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(canon)
	var alg string
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("acs: ECDSA-P256 requires a P-256 key")
		}
		alg = AlgorithmECDSAP256
		if sig, err = ecdsa.SignASN1(rand.Reader, k, digest[:]); err != nil {
			return nil, err
		}
	case *rsa.PrivateKey:
		alg = AlgorithmRSAPSSSHA256
		if sig, err = rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest[:],
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("acs: no ACS signature algorithm for a %T key", key)
	}
	req.Params.Signature = &Signature{
		Algorithm: alg,
		Value:     base64.StdEncoding.EncodeToString(sig),
		KeyID:     keyID,
	}
	return json.Marshal(req)
}
