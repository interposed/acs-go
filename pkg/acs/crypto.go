package acs

// ACS-Crypto. The published v0.1.0 request-envelope schema enumerates the
// signature algorithms: HMAC-SHA256 (the ACS-Core baseline, sign.go),
// ECDSA-P256, RSA-PSS-SHA256, the PQC family (ML-DSA-44/65/87,
// SLH-DSA-128s/128f) and two hybrids (ML-DSA-65+ECDSA-P256,
// ML-DSA-65+RSA-PSS-SHA256). This file implements everything but SLH-DSA with
// the standard library: the two classical asymmetric algorithms, the three
// ML-DSA parameter sets (crypto/mldsa, Go 1.27, FIPS 204), and both hybrids.
//
// The SLH-DSA algorithms are recognized by name and refused with an explicit
// error: Go's standard library has no FIPS 205 implementation yet, and this
// package is deliberately stdlib-only. They verify fail-closed, never skipped.
//
// Encoding notes: the schema fixes the algorithm names, the base64 value, and
// the hybrid composite (4-byte big-endian length-prefixed
// pqc_sig || classical_sig), but not the single-signature byte encodings.
// This implementation uses the conventional ones - ASN.1 DER for ECDSA-P256
// (over the SHA-256 digest of the JCS signing input), RSASSA-PSS with SHA-256
// and salt length equal to the hash length, and pure ML-DSA over the JCS
// signing input itself with an empty context string - pending the
// specification prose (Specification 8.6) stating them. If the spec lands on
// different encodings, interop fails loudly at verification, never silently.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Signature algorithm identifiers from the published v0.1.0 envelope schema.
const (
	AlgorithmECDSAP256    = "ECDSA-P256"
	AlgorithmRSAPSSSHA256 = "RSA-PSS-SHA256"
	AlgorithmMLDSA44      = "ML-DSA-44"
	AlgorithmMLDSA65      = "ML-DSA-65"
	AlgorithmMLDSA87      = "ML-DSA-87"
	// The hybrids pair ML-DSA-65 with a classical signature over the same
	// signing input; both halves must verify.
	AlgorithmHybridECDSA = "ML-DSA-65+ECDSA-P256"
	AlgorithmHybridRSA   = "ML-DSA-65+RSA-PSS-SHA256"
)

// slhdsaAlgorithms are the schema identifiers this package recognizes but
// cannot verify: refused with an explicit error until the standard library
// carries FIPS 205.
var slhdsaAlgorithms = map[string]bool{
	"SLH-DSA-128s": true, "SLH-DSA-128f": true,
}

// mldsaParams maps an ML-DSA algorithm identifier to its parameter set.
var mldsaParams = map[string]mldsa.Parameters{
	AlgorithmMLDSA44: mldsa.MLDSA44(),
	AlgorithmMLDSA65: mldsa.MLDSA65(),
	AlgorithmMLDSA87: mldsa.MLDSA87(),
}

// VerificationKeys maps a key_id to the public key it names: *ecdsa.PublicKey
// (P-256) for ECDSA-P256, *rsa.PublicKey for RSA-PSS-SHA256,
// *mldsa.PublicKey for the ML-DSA algorithms, and HybridKey for the hybrids.
type VerificationKeys map[string]crypto.PublicKey

// HybridKey is the verification-side key descriptor for a hybrid algorithm:
// one key_id pinning both component keys, as the schema's key_id description
// has it. Classical is *ecdsa.PublicKey (P-256) for ML-DSA-65+ECDSA-P256 or
// *rsa.PublicKey for ML-DSA-65+RSA-PSS-SHA256.
type HybridKey struct {
	MLDSA     *mldsa.PublicKey
	Classical crypto.PublicKey
}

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
		return verifyECDSA(pub, es.keyID, es.canon, es.value)
	case AlgorithmRSAPSSSHA256:
		pub, err := publicKey[*rsa.PublicKey](pubKeys, es.keyID)
		if err != nil {
			return err
		}
		return verifyRSAPSS(pub, es.canon, es.value)
	case AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87:
		pub, err := publicKey[*mldsa.PublicKey](pubKeys, es.keyID)
		if err != nil {
			return err
		}
		return verifyMLDSA(pub, es.alg, es.keyID, es.canon, es.value)
	case AlgorithmHybridECDSA, AlgorithmHybridRSA:
		hyb, err := publicKey[HybridKey](pubKeys, es.keyID)
		if err != nil {
			return err
		}
		pqcSig, classicalSig, err := splitComposite(es.value)
		if err != nil {
			return err
		}
		// Both halves must verify over the same signing input: a hybrid that
		// accepted either alone would be no stronger than its weaker half.
		if err := verifyMLDSA(hyb.MLDSA, AlgorithmMLDSA65, es.keyID, es.canon, pqcSig); err != nil {
			return err
		}
		switch es.alg {
		case AlgorithmHybridECDSA:
			pub, ok := hyb.Classical.(*ecdsa.PublicKey)
			if !ok {
				return fmt.Errorf("acs: key_id %q hybrid classical key is a %T, want ECDSA P-256", es.keyID, hyb.Classical)
			}
			return verifyECDSA(pub, es.keyID, es.canon, classicalSig)
		default:
			pub, ok := hyb.Classical.(*rsa.PublicKey)
			if !ok {
				return fmt.Errorf("acs: key_id %q hybrid classical key is a %T, want RSA", es.keyID, hyb.Classical)
			}
			return verifyRSAPSS(pub, es.canon, classicalSig)
		}
	default:
		if slhdsaAlgorithms[es.alg] {
			return fmt.Errorf("acs: signature algorithm %q is in the ACS enum but not implemented here (no standard-library SLH-DSA yet); refused fail-closed", es.alg)
		}
		return fmt.Errorf("acs: unknown signature algorithm %q", es.alg)
	}
}

// verifyECDSA checks an ECDSA-P256 signature (ASN.1 DER over the SHA-256
// digest of the signing input).
func verifyECDSA(pub *ecdsa.PublicKey, keyID string, canon, sig []byte) error {
	if pub.Curve != elliptic.P256() {
		return fmt.Errorf("acs: key_id %q is ECDSA but not P-256", keyID)
	}
	digest := sha256.Sum256(canon)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return errors.New("acs: envelope signature mismatch")
	}
	return nil
}

// verifyRSAPSS checks an RSA-PSS-SHA256 signature.
func verifyRSAPSS(pub *rsa.PublicKey, canon, sig []byte) error {
	digest := sha256.Sum256(canon)
	if err := rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig,
		&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}); err != nil {
		return errors.New("acs: envelope signature mismatch")
	}
	return nil
}

// verifyMLDSA checks a pure ML-DSA signature over the signing input (empty
// context), requiring the key's parameter set to match the named algorithm so
// a key cannot verify under a weaker set than its key_id promises.
func verifyMLDSA(pub *mldsa.PublicKey, alg, keyID string, canon, sig []byte) error {
	if pub == nil {
		return fmt.Errorf("acs: key_id %q has no ML-DSA key", keyID)
	}
	if pub.Parameters() != mldsaParams[alg] {
		return fmt.Errorf("acs: key_id %q holds a different ML-DSA parameter set than %s", keyID, alg)
	}
	if err := mldsa.Verify(pub, canon, sig, nil); err != nil {
		return errors.New("acs: envelope signature mismatch")
	}
	return nil
}

// splitComposite decodes the schema's hybrid signature value: 4-byte
// big-endian length-prefixed pqc_sig then classical_sig, with no bytes to
// spare. Trailing garbage is refused: an encoding a verifier partly ignores
// is an opening for mischief.
func splitComposite(value []byte) (pqc, classical []byte, err error) {
	rest := value
	next := func() ([]byte, error) {
		if len(rest) < 4 {
			return nil, errors.New("acs: hybrid signature too short for a length prefix")
		}
		n := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return nil, errors.New("acs: hybrid signature length prefix exceeds the value")
		}
		part := rest[:n]
		rest = rest[n:]
		return part, nil
	}
	if pqc, err = next(); err != nil {
		return nil, nil, err
	}
	if classical, err = next(); err != nil {
		return nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, errors.New("acs: hybrid signature carries trailing bytes")
	}
	return pqc, classical, nil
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
// RSA-PSS-SHA256, and an *mldsa.PrivateKey signs its own parameter set
// (ML-DSA-44/65/87). Any other key (another curve included) is refused: the
// schema enumerates exactly these algorithms.
func SignRequestWith(req *Request, keyID string, key crypto.Signer) ([]byte, error) {
	canon, err := signingInput(req)
	if err != nil {
		return nil, err
	}
	alg, sig, err := signCanon(canon, key)
	if err != nil {
		return nil, err
	}
	req.Params.Signature = &Signature{
		Algorithm: alg,
		Value:     base64.StdEncoding.EncodeToString(sig),
		KeyID:     keyID,
	}
	return json.Marshal(req)
}

// signCanon signs the canonical input under key, returning the ACS algorithm
// name the key type implies alongside the signature bytes.
func signCanon(canon []byte, key crypto.Signer) (alg string, sig []byte, err error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return "", nil, errors.New("acs: ECDSA-P256 requires a P-256 key")
		}
		digest := sha256.Sum256(canon)
		sig, err = ecdsa.SignASN1(rand.Reader, k, digest[:])
		return AlgorithmECDSAP256, sig, err
	case *rsa.PrivateKey:
		digest := sha256.Sum256(canon)
		sig, err = rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest[:],
			&rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		return AlgorithmRSAPSSSHA256, sig, err
	case *mldsa.PrivateKey:
		alg, err = mldsaAlgName(k.PublicKey().Parameters())
		if err != nil {
			return "", nil, err
		}
		// Pure ML-DSA over the signing input itself, empty context: ML-DSA
		// hashes internally, so no external digest step.
		sig, err = k.Sign(rand.Reader, canon, &mldsa.Options{})
		return alg, sig, err
	default:
		return "", nil, fmt.Errorf("acs: no ACS signature algorithm for a %T key", key)
	}
}

// mldsaAlgName names the ACS algorithm for an ML-DSA parameter set.
func mldsaAlgName(params mldsa.Parameters) (string, error) {
	for name, p := range mldsaParams {
		if p == params {
			return name, nil
		}
	}
	return "", errors.New("acs: unrecognized ML-DSA parameter set")
}

// SignRequestHybrid signs req under a hybrid algorithm: ML-DSA-65 plus a
// classical key over the same signing input, composed as the schema's 4-byte
// big-endian length-prefixed pqc_sig || classical_sig. The classical key
// picks the hybrid: a P-256 *ecdsa.PrivateKey makes ML-DSA-65+ECDSA-P256, an
// *rsa.PrivateKey makes ML-DSA-65+RSA-PSS-SHA256. The ML-DSA key must be the
// 65 parameter set: the schema defines no other hybrid.
func SignRequestHybrid(req *Request, keyID string, pqc *mldsa.PrivateKey, classical crypto.Signer) ([]byte, error) {
	if pqc == nil || pqc.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("acs: hybrid signing requires an ML-DSA-65 key")
	}
	canon, err := signingInput(req)
	if err != nil {
		return nil, err
	}
	classicalAlg, classicalSig, err := signCanon(canon, classical)
	if err != nil {
		return nil, err
	}
	var alg string
	switch classicalAlg {
	case AlgorithmECDSAP256:
		alg = AlgorithmHybridECDSA
	case AlgorithmRSAPSSSHA256:
		alg = AlgorithmHybridRSA
	default:
		return nil, fmt.Errorf("acs: no hybrid pairs ML-DSA-65 with %s", classicalAlg)
	}
	pqcSig, err := pqc.Sign(rand.Reader, canon, &mldsa.Options{})
	if err != nil {
		return nil, err
	}
	value := make([]byte, 0, 8+len(pqcSig)+len(classicalSig))
	value = binary.BigEndian.AppendUint32(value, uint32(len(pqcSig)))
	value = append(value, pqcSig...)
	value = binary.BigEndian.AppendUint32(value, uint32(len(classicalSig)))
	value = append(value, classicalSig...)
	req.Params.Signature = &Signature{
		Algorithm: alg,
		Value:     base64.StdEncoding.EncodeToString(value),
		KeyID:     keyID,
	}
	return json.Marshal(req)
}
