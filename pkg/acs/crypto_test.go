package acs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func signableRequest() *Request {
	return &Request{
		JSONRPC: "2.0", Method: MethodToolCallRequest, ID: json.RawMessage(`7`),
		Params: Params{
			ACSVersion: Version, RequestID: "req-crypto", Timestamp: "2026-11-13T00:00:00Z",
			Metadata: Metadata{AgentID: "agent-1", SessionID: "sess-1"},
			Payload:  json.RawMessage(`{"tool":{"name":"Bash"},"arguments":{"command":{"value":"ls"}}}`),
		},
	}
}

func TestECDSASignedEnvelopeVerifiesUnderTheRightKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, err := SignRequestWith(signableRequest(), "ec-1", key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub := VerificationKeys{"ec-1": &key.PublicKey}
	if err := VerifyEnvelope(body, nil, pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := VerifyEnvelope(body, nil, VerificationKeys{"ec-1": &other.PublicKey}); err == nil {
		t.Fatal("a different key verified the signature")
	}
}

func TestECDSATamperedEnvelopeIsRejected(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, _ := SignRequestWith(signableRequest(), "ec-1", key)
	tampered := bytes.Replace(body, []byte(`"ls"`), []byte(`"rm -rf /"`), 1)
	if bytes.Equal(tampered, body) {
		t.Fatal("tamper did not land")
	}
	if err := VerifyEnvelope(tampered, nil, VerificationKeys{"ec-1": &key.PublicKey}); err == nil {
		t.Fatal("tampered envelope verified")
	}
}

func TestRSAPSSSignedEnvelopeRoundTrips(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	body, err := SignRequestWith(signableRequest(), "rsa-1", key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	var req Request
	_ = json.Unmarshal(body, &req)
	if req.Params.Signature.Algorithm != AlgorithmRSAPSSSHA256 {
		t.Fatalf("algorithm %q, want %q", req.Params.Signature.Algorithm, AlgorithmRSAPSSSHA256)
	}
	if err := VerifyEnvelope(body, nil, VerificationKeys{"rsa-1": &key.PublicKey}); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestNonP256CurveIsRefusedAtSigning(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := SignRequestWith(signableRequest(), "ec-384", key); err == nil {
		t.Fatal("a P-384 key signed under the ECDSA-P256 algorithm name")
	}
}

// (ML-DSA-65 was refused-by-name until Go 1.27's crypto/mldsa; its round-trip
// tests live below, and TestSLHDSANamesAreStillRefusedExplicitly pins the
// refusal behavior for the algorithms that remain unimplemented.)

func TestKeyTypeMismatchIsRefused(t *testing.T) {
	// An ECDSA-P256 signature whose key_id resolves to an RSA key must not
	// verify by accident of configuration.
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, _ := SignRequestWith(signableRequest(), "k1", ec)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	if err := VerifyEnvelope(body, nil, VerificationKeys{"k1": &rsaKey.PublicKey}); err == nil {
		t.Fatal("algorithm/key-type mismatch verified")
	}
}

func TestHMACStillVerifiesThroughVerifyEnvelope(t *testing.T) {
	secret := []byte("shared")
	body, err := SignRequest(signableRequest(), "mac-1", secret)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyEnvelope(body, HMACKeys{"mac-1": secret}, nil); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifyEnvelope(body, HMACKeys{"mac-1": []byte("wrong")}, nil); err == nil {
		t.Fatal("wrong HMAC secret verified")
	}
}

func TestMLDSASignedEnvelopeRoundTripsAllParameterSets(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		body, err := SignRequestWith(signableRequest(), "pq-1", key)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		var req Request
		_ = json.Unmarshal(body, &req)
		want, _ := mldsaAlgName(params)
		if req.Params.Signature.Algorithm != want {
			t.Fatalf("algorithm %q, want %q", req.Params.Signature.Algorithm, want)
		}
		pub := VerificationKeys{"pq-1": key.PublicKey()}
		if err := VerifyEnvelope(body, nil, pub); err != nil {
			t.Fatalf("%s verify: %v", want, err)
		}
		tampered := bytes.Replace(body, []byte(`"ls"`), []byte(`"rm -rf /"`), 1)
		if err := VerifyEnvelope(tampered, nil, pub); err == nil {
			t.Fatalf("%s: tampered envelope verified", want)
		}
	}
}

func TestMLDSAWrongKeyAndWrongParameterSetAreRejected(t *testing.T) {
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	body, _ := SignRequestWith(signableRequest(), "pq-1", key)
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if err := VerifyEnvelope(body, nil, VerificationKeys{"pq-1": other.PublicKey()}); err == nil {
		t.Fatal("a different ML-DSA key verified the signature")
	}
	// A key of another parameter set must be refused by name, not tried: the
	// key_id's key must match what the algorithm string promises.
	k87, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	err := VerifyEnvelope(body, nil, VerificationKeys{"pq-1": k87.PublicKey()})
	if err == nil || !strings.Contains(err.Error(), "parameter set") {
		t.Fatalf("parameter-set mismatch not refused by name: %v", err)
	}
}

func TestHybridSignedEnvelopeRoundTrips(t *testing.T) {
	pqc, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, err := SignRequestHybrid(signableRequest(), "hy-1", pqc, ec)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	var req Request
	_ = json.Unmarshal(body, &req)
	if req.Params.Signature.Algorithm != AlgorithmHybridECDSA {
		t.Fatalf("algorithm %q, want %q", req.Params.Signature.Algorithm, AlgorithmHybridECDSA)
	}
	keys := VerificationKeys{"hy-1": HybridKey{MLDSA: pqc.PublicKey(), Classical: &ec.PublicKey}}
	if err := VerifyEnvelope(body, nil, keys); err != nil {
		t.Fatalf("verify: %v", err)
	}
	tampered := bytes.Replace(body, []byte(`"ls"`), []byte(`"rm -rf /"`), 1)
	if err := VerifyEnvelope(tampered, nil, keys); err == nil {
		t.Fatal("tampered hybrid envelope verified")
	}
}

func TestHybridRejectsWhenEitherHalfFails(t *testing.T) {
	pqc, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, _ := SignRequestHybrid(signableRequest(), "hy-1", pqc, ec)

	otherPQC, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if err := VerifyEnvelope(body, nil, VerificationKeys{"hy-1": HybridKey{
		MLDSA: otherPQC.PublicKey(), Classical: &ec.PublicKey}}); err == nil {
		t.Fatal("hybrid verified with the wrong ML-DSA key")
	}
	otherEC, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := VerifyEnvelope(body, nil, VerificationKeys{"hy-1": HybridKey{
		MLDSA: pqc.PublicKey(), Classical: &otherEC.PublicKey}}); err == nil {
		t.Fatal("hybrid verified with the wrong classical key")
	}
}

func TestHybridRSAVariantRoundTrips(t *testing.T) {
	pqc, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	body, err := SignRequestHybrid(signableRequest(), "hy-2", pqc, rsaKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	var req Request
	_ = json.Unmarshal(body, &req)
	if req.Params.Signature.Algorithm != AlgorithmHybridRSA {
		t.Fatalf("algorithm %q, want %q", req.Params.Signature.Algorithm, AlgorithmHybridRSA)
	}
	keys := VerificationKeys{"hy-2": HybridKey{MLDSA: pqc.PublicKey(), Classical: &rsaKey.PublicKey}}
	if err := VerifyEnvelope(body, nil, keys); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestHybridCompositeTrailingBytesRefused(t *testing.T) {
	pqc, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	body, _ := SignRequestHybrid(signableRequest(), "hy-1", pqc, ec)
	var req Request
	_ = json.Unmarshal(body, &req)
	raw, _ := base64.StdEncoding.DecodeString(req.Params.Signature.Value)
	req.Params.Signature.Value = base64.StdEncoding.EncodeToString(append(raw, 0x00))
	rebodied, _ := json.Marshal(&req)
	err := VerifyEnvelope(rebodied, nil, VerificationKeys{"hy-1": HybridKey{
		MLDSA: pqc.PublicKey(), Classical: &ec.PublicKey}})
	if err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing composite bytes not refused: %v", err)
	}
}

func TestHybridSigningRequiresMLDSA65(t *testing.T) {
	k44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := SignRequestHybrid(signableRequest(), "hy-1", k44, ec); err == nil {
		t.Fatal("a 44 key signed the 65 hybrid")
	}
}

func TestSLHDSANamesAreStillRefusedExplicitly(t *testing.T) {
	req := signableRequest()
	req.Params.Signature = &Signature{
		Algorithm: "SLH-DSA-128s",
		Value:     base64.StdEncoding.EncodeToString([]byte("x")),
		KeyID:     "slh-1",
	}
	body, _ := json.Marshal(req)
	err := VerifyEnvelope(body, nil, VerificationKeys{})
	if err == nil || !bytes.Contains([]byte(err.Error()), []byte("SLH-DSA-128s")) {
		t.Fatalf("SLH-DSA not refused by name: %v", err)
	}
}
