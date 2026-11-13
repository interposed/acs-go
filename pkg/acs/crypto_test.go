package acs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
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

func TestPQCAlgorithmNamesAreRefusedExplicitly(t *testing.T) {
	// A signature naming a schema algorithm we cannot verify must fail closed
	// with an error that names the algorithm, never be skipped.
	req := signableRequest()
	req.Params.Signature = &Signature{
		Algorithm: "ML-DSA-65",
		Value:     base64.StdEncoding.EncodeToString([]byte("x")),
		KeyID:     "pq-1",
	}
	body, _ := json.Marshal(req)
	err := VerifyEnvelope(body, nil, VerificationKeys{})
	if err == nil {
		t.Fatal("ML-DSA-65 signature was not refused")
	}
	if !bytes.Contains([]byte(err.Error()), []byte("ML-DSA-65")) {
		t.Fatalf("refusal does not name the algorithm: %v", err)
	}
}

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
