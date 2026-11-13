package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	acs "github.com/interposed/acs-go/pkg/acs"
)

const envelope = `{"jsonrpc":"2.0","method":"steps/toolCallRequest","id":1,` +
	`"params":{"acs_version":"0.1.0","request_id":"r1","timestamp":"2026-11-13T00:00:00Z",` +
	`"metadata":{"agent_id":"a1","session_id":"s1"},` +
	`"payload":{"tool":{"name":"bash"},"capability":"process.execute","arguments":{}}}}`

func TestSignedOutputVerifiesUnderTheSameKey(t *testing.T) {
	var out bytes.Buffer
	secret := []byte("shared-secret")
	if err := run(strings.NewReader(envelope), &out, "k1", secret, nil); err != nil {
		t.Fatalf("run: %v", err)
	}
	signed := bytes.TrimRight(out.Bytes(), "\n")
	if err := acs.VerifyEnvelopeHMAC(signed, acs.HMACKeys{"k1": secret}); err != nil {
		t.Fatalf("signed envelope does not verify: %v", err)
	}
	if err := acs.VerifyEnvelopeHMAC(signed, acs.HMACKeys{"k1": []byte("wrong")}); err == nil {
		t.Fatal("envelope verified under the wrong secret")
	}
}

func TestMalformedEnvelopeIsRefused(t *testing.T) {
	var out bytes.Buffer
	if err := run(strings.NewReader("{not json"), &out, "k1", []byte("s"), nil); err == nil {
		t.Fatal("malformed envelope was signed")
	}
	if out.Len() != 0 {
		t.Fatal("output written despite error")
	}
}

func TestKeyPEMSignsECDSA(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ec)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	signer, err := loadSigner(pemBytes)
	if err != nil {
		t.Fatalf("loadSigner: %v", err)
	}
	var out bytes.Buffer
	if err := run(strings.NewReader(envelope), &out, "ec-1", nil, signer); err != nil {
		t.Fatalf("run: %v", err)
	}
	signed := bytes.TrimRight(out.Bytes(), "\n")
	if err := acs.VerifyEnvelope(signed, nil, acs.VerificationKeys{"ec-1": &ec.PublicKey}); err != nil {
		t.Fatalf("signed envelope does not verify: %v", err)
	}
}

func TestLoadSignerRefusesUnusableKeys(t *testing.T) {
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = edPub
	der, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := loadSigner(pemBytes); err == nil {
		t.Fatal("an ed25519 key was accepted though the ACS enum has no algorithm for it")
	}
	if _, err := loadSigner([]byte("not pem")); err == nil {
		t.Fatal("non-PEM input was accepted")
	}
}

func TestKeyPEMSignsMLDSA(t *testing.T) {
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(pq)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	signer, err := loadSigner(pemBytes)
	if err != nil {
		t.Fatalf("loadSigner: %v", err)
	}
	var out bytes.Buffer
	if err := run(strings.NewReader(envelope), &out, "pq-1", nil, signer); err != nil {
		t.Fatalf("run: %v", err)
	}
	signed := bytes.TrimRight(out.Bytes(), "\n")
	if err := acs.VerifyEnvelope(signed, nil, acs.VerificationKeys{"pq-1": pq.PublicKey()}); err != nil {
		t.Fatalf("signed envelope does not verify: %v", err)
	}
}
