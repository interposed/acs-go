package acs

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// --- JCS canonicalization ---------------------------------------------------

func canonOf(t *testing.T, raw string) string {
	t.Helper()
	var v any
	if err := decodeStrict([]byte(raw), &v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	out, err := canonicalize(v)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	return string(out)
}

func TestJCSSortsKeysAndStripsWhitespace(t *testing.T) {
	got := canonOf(t, `{ "b": 2, "a": 1, "nested": { "z": null, "y": [true, false] } }`)
	want := `{"a":1,"b":2,"nested":{"y":[true,false],"z":null}}`
	if got != want {
		t.Errorf("canon = %s, want %s", got, want)
	}
}

// RFC 8785 sorts keys by UTF-16 code units: a supplementary-plane character
// (U+1D306, surrogate pair starting 0xD834) sorts BEFORE U+E000 (a single code
// unit 0xE000), although in UTF-8 byte order it would come first too... the
// discriminating case is U+FF61 (0xFF61) vs U+1D306 (0xD834 0xDF06): UTF-16
// puts the surrogate pair first, UTF-8 byte order puts U+FF61 first.
func TestJCSKeyOrderIsUTF16NotUTF8(t *testing.T) {
	got := canonOf(t, `{"｡":1,"𝌆":2}`)
	want := `{"` + "\U0001D306" + `":2,"` + "｡" + `":1}`
	if got != want {
		t.Errorf("canon = %q, want %q (surrogate pair must sort first)", got, want)
	}
}

func TestJCSStringEscapes(t *testing.T) {
	got := canonOf(t, `{"s":"A\u000A\u0008\u001F\"\\"}`)
	want := `{"s":"A\n\b\u001f\"\\"}`
	if got != want {
		t.Errorf("canon = %q, want %q", got, want)
	}
}

func TestJCSIntegersPassFloatsRefused(t *testing.T) {
	if got := canonOf(t, `{"n":-42,"z":-0}`); got != `{"n":-42,"z":0}` {
		t.Errorf("canon = %s", got)
	}
	var v any
	if err := decodeStrict([]byte(`{"f":1.5}`), &v); err != nil {
		t.Fatal(err)
	}
	if _, err := canonicalize(v); err == nil {
		t.Fatal("non-integer number must be refused (fail-closed subset)")
	}
}

// --- sign / verify ----------------------------------------------------------

var testKeys = HMACKeys{"k1": []byte("super-secret")}

func signedToolCall(t *testing.T, cmd string) []byte {
	t.Helper()
	payload, _ := json.Marshal(ToolCallRequest{
		Tool: Tool{Name: "Bash"}, Capability: "process.execute", RawCommand: cmd,
		Arguments: map[string]Argument{"command": {Value: json.RawMessage(`"` + cmd + `"`)}},
	})
	req := &Request{
		JSONRPC: "2.0", Method: MethodToolCallRequest, ID: json.RawMessage(`"s1"`),
		Params: Params{ACSVersion: Version, RequestID: "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11",
			Timestamp: "2026-11-13T14:02:11Z",
			Metadata:  Metadata{AgentID: "a", SessionID: "5b7a6e2a-6a2e-4b7a-9f2e-6a6d2e6a9a22"},
			Payload:   payload},
	}
	body, err := SignRequest(req, "k1", testKeys["k1"])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return body
}

func TestSignThenVerifyRoundTrip(t *testing.T) {
	body := signedToolCall(t, "ls -la")
	if err := VerifyEnvelopeHMAC(body, testKeys); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	body := signedToolCall(t, "ls -la")
	tampered := []byte(strings.Replace(string(body), "ls -la", "rm -rf /", 1))
	if err := VerifyEnvelopeHMAC(tampered, testKeys); err == nil {
		t.Fatal("tampered envelope must not verify")
	}
}

func TestVerifyUnknownKeyIDFails(t *testing.T) {
	body := signedToolCall(t, "ls")
	if err := VerifyEnvelopeHMAC(body, HMACKeys{"other": []byte("x")}); err == nil {
		t.Fatal("unknown key_id must fail")
	}
}

func TestVerifyNoSignatureIsSentinel(t *testing.T) {
	env, _ := json.Marshal(Request{JSONRPC: "2.0", Method: MethodSystemPing, ID: json.RawMessage(`1`),
		Params: Params{ACSVersion: Version, RequestID: "r", Metadata: Metadata{AgentID: "a", SessionID: "s"}}})
	if err := VerifyEnvelopeHMAC(env, testKeys); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("err = %v, want ErrNoSignature", err)
	}
}

func TestVerifyRejectsNonBaselineAlgorithm(t *testing.T) {
	body := signedToolCall(t, "ls")
	swapped := []byte(strings.Replace(string(body), AlgorithmHMACSHA256, "ML-DSA-65", 1))
	if err := VerifyEnvelopeHMAC(swapped, testKeys); err == nil || errors.Is(err, ErrNoSignature) {
		t.Fatalf("non-baseline algorithm must fail closed, got %v", err)
	}
}

// Field order must not matter: the signature covers the canonical form.
func TestVerifySurvivesFieldReordering(t *testing.T) {
	body := signedToolCall(t, "ls")
	var v map[string]any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(v) // Go maps re-serialize in sorted-ish different order
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelopeHMAC(reordered, testKeys); err != nil {
		t.Fatalf("reordered envelope must still verify: %v", err)
	}
}

// --- guardian integration ---------------------------------------------------

func postRaw(t *testing.T, g *Guardian, body []byte) Response {
	t.Helper()
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/acs", strings.NewReader(string(body))))
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	return resp
}

func TestGuardianAcceptsValidSignature(t *testing.T) {
	g := New(fakeDecider{})
	g.HMACKeys = testKeys
	g.RequireSignature = true
	resp := postRaw(t, g, signedToolCall(t, "ls -la"))
	if resp.Result == nil || resp.Result.Decision != DecisionAllow {
		t.Fatalf("want allow, got %+v / %+v", resp.Result, resp.Error)
	}
}

func TestGuardianDeniesTamperedSignatureOnGate(t *testing.T) {
	g := New(fakeDecider{})
	g.HMACKeys = testKeys
	body := []byte(strings.Replace(string(signedToolCall(t, "ls")), `"ls"`, `"id"`, 1))
	resp := postRaw(t, g, body)
	if resp.Result == nil || resp.Result.Decision != DecisionDeny {
		t.Fatalf("tampered gate envelope must deny, got %+v / %+v", resp.Result, resp.Error)
	}
	found := false
	for _, c := range resp.Result.ReasonCodes {
		if c == "signature_invalid" {
			found = true
		}
	}
	if !found {
		t.Errorf("reason codes %v missing signature_invalid", resp.Result.ReasonCodes)
	}
}

func TestGuardianRequireSignatureDeniesUnsigned(t *testing.T) {
	g := New(fakeDecider{})
	g.HMACKeys = testKeys
	g.RequireSignature = true
	resp := post(t, g, toolCallEnvelope("u1", "ls -la")) // unsigned helper from guardian_test
	if resp.Result == nil || resp.Result.Decision != DecisionDeny {
		t.Fatalf("unsigned envelope must deny under RequireSignature, got %+v / %+v", resp.Result, resp.Error)
	}
}

func TestGuardianWithoutKeysStillServesUnsigned(t *testing.T) {
	g := New(fakeDecider{}) // no keys, no requirement: pre-signature behavior
	resp := post(t, g, toolCallEnvelope("u2", "ls -la"))
	if resp.Result == nil || resp.Result.Decision != DecisionAllow {
		t.Fatalf("unsigned envelope should pass with no signature config, got %+v", resp.Result)
	}
}

// A signature present but invalid is refused even when signatures are not
// required: a bad signature is worse than none.
func TestGuardianInvalidSignatureRefusedEvenWhenOptional(t *testing.T) {
	g := New(fakeDecider{})
	g.HMACKeys = testKeys
	g.RequireSignature = false
	body := []byte(strings.Replace(string(signedToolCall(t, "ls")), "k1", "k2", 1))
	resp := postRaw(t, g, body)
	if resp.Result == nil || resp.Result.Decision != DecisionDeny {
		t.Fatalf("invalid signature must deny even when optional, got %+v / %+v", resp.Result, resp.Error)
	}
}

// TestVerifyEnvelopeRefusesTrailingBytes pins the run-5 fix: a byte slice
// holding a signed envelope plus ANY trailing content no longer verifies -
// the signature's coverage and the function's "exactly as received" contract
// now agree.
func TestVerifyEnvelopeRefusesTrailingBytes(t *testing.T) {
	signed := signedToolCall(t, "ls -la")
	if err := VerifyEnvelopeHMAC(signed, testKeys); err != nil {
		t.Fatalf("control: clean envelope must verify: %v", err)
	}
	for name, suffix := range map[string]string{
		"second document": `{"jsonrpc":"2.0","id":99,"method":"steps/toolCallRequest","params":{}}`,
		"garbage":         `trailing-garbage`,
	} {
		raw := append(append([]byte{}, signed...), []byte(suffix)...)
		if err := VerifyEnvelopeHMAC(raw, testKeys); err == nil {
			t.Errorf("%s: envelope with trailing bytes verified", name)
		}
	}
}

// TestVerifyEnvelopeRefusesCloserPrefixedTrailers pins the run-6 re-fix: the
// trailer classes json.Decoder.More() answered false for - a closing brace or
// bracket run, and a closer-introduced second document - are refused like
// every other trailer, via the terminal-EOF probe.
func TestVerifyEnvelopeRefusesCloserPrefixedTrailers(t *testing.T) {
	signed := signedToolCall(t, "ls -la")
	for name, suffix := range map[string]string{
		"brace run":              `}}}}`,
		"bracket then document":  `]{"jsonrpc":"2.0","id":99,"method":"steps/toolCallRequest","params":{}}`,
		"brace newline document": "}\n" + `{"jsonrpc":"2.0","id":99,"method":"x","params":{}}`,
		"single closer":          `]`,
	} {
		raw := append(append([]byte{}, signed...), []byte(suffix)...)
		if err := VerifyEnvelopeHMAC(raw, testKeys); err == nil {
			t.Errorf("%s: closer-prefixed trailer verified", name)
		}
	}
	if err := VerifyEnvelopeHMAC(signed, testKeys); err != nil {
		t.Fatalf("control: clean envelope must verify: %v", err)
	}
}
