package main

import (
	"bytes"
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
	if err := run(strings.NewReader(envelope), &out, "k1", secret); err != nil {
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
	if err := run(strings.NewReader("{not json"), &out, "k1", []byte("s")); err == nil {
		t.Fatal("malformed envelope was signed")
	}
	if out.Len() != 0 {
		t.Fatal("output written despite error")
	}
}
