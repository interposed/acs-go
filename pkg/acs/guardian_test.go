package acs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeDecider denies any tool call whose raw_command matches a destructive
// pattern, errors when told to, and otherwise allows. It stands in for the
// core-backed decider so the wire layer can be tested in isolation.
type fakeDecider struct{ boom bool }

func (f fakeDecider) DecideToolCall(_ context.Context, _ *Request, tc ToolCallRequest) (Verdict, error) {
	if f.boom {
		return Verdict{}, errors.New("policy engine unreachable")
	}
	if strings.Contains(tc.RawCommand, "rm -rf") {
		return Verdict{Decision: DecisionDeny, Reasoning: "destructive shell command blocked",
			ReasonCodes: []string{"destructive_shell_command_blocked"}}, nil
	}
	return Verdict{Decision: DecisionAllow}, nil
}

// toolCallEnvelope builds a valid steps/toolCallRequest request envelope around a
// raw command, as a host shim would.
func toolCallEnvelope(id, rawCmd string) []byte {
	payload, _ := json.Marshal(ToolCallRequest{
		Tool:       Tool{Name: "Bash"},
		Capability: "process.execute",
		RawCommand: rawCmd,
		Arguments:  map[string]Argument{"command": {Value: json.RawMessage(`"` + rawCmd + `"`)}},
	})
	env, _ := json.Marshal(Request{
		JSONRPC: "2.0",
		Method:  MethodToolCallRequest,
		ID:      json.RawMessage(`"` + id + `"`),
		Params: Params{
			ACSVersion: Version,
			RequestID:  "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11",
			Timestamp:  "2026-11-13T14:02:11Z",
			Metadata:   Metadata{AgentID: "research-assistant", SessionID: "5b7a6e2a-6a2e-4b7a-9f2e-6a6d2e6a9a22"},
			Payload:    payload,
		},
	})
	return env
}

func post(t *testing.T, g *Guardian, body []byte) Response {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/acs", strings.NewReader(string(body)))
	g.ServeHTTP(rec, req)
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v (body: %s)", err, rec.Body.String())
	}
	return resp
}

func decision(t *testing.T, resp Response) Decision {
	t.Helper()
	if resp.Result == nil {
		t.Fatalf("no result in response (error: %+v)", resp.Error)
	}
	return resp.Result.Decision
}

func TestGuardianAllowsBenignCommand(t *testing.T) {
	g := New(fakeDecider{})
	resp := post(t, g, toolCallEnvelope("1", "ls -la"))
	if d := decision(t, resp); d != DecisionAllow {
		t.Errorf("decision = %q, want allow", d)
	}
	// id must echo the request id verbatim.
	if string(resp.ID) != `"1"` {
		t.Errorf("id = %s, want \"1\"", resp.ID)
	}
}

func TestGuardianDeniesDestructiveCommand(t *testing.T) {
	g := New(fakeDecider{})
	resp := post(t, g, toolCallEnvelope("2", "rm -rf /"))
	if d := decision(t, resp); d != DecisionDeny {
		t.Fatalf("decision = %q, want deny", d)
	}
	if resp.Result.Reasoning == "" {
		t.Error("deny must carry a reasoning string (schema requires it)")
	}
	if resp.Result.RequestID != "b3e1c9f0-3b21-4b7a-9f2e-6a6d2e6a9a11" {
		t.Errorf("request_id = %q, not echoed from params", resp.Result.RequestID)
	}
}

// The core of the fail-closed guarantee: when the decider cannot reach a verdict,
// the gate denies rather than proceeding (the opposite of ACS's reference default).
func TestGuardianFailsClosedOnDeciderError(t *testing.T) {
	g := New(fakeDecider{boom: true})
	resp := post(t, g, toolCallEnvelope("3", "ls -la"))
	if d := decision(t, resp); d != DecisionDeny {
		t.Fatalf("decision = %q, want deny (fail-closed)", d)
	}
	if len(resp.Result.ReasonCodes) == 0 {
		t.Error("fail-closed deny should carry a reason code")
	}
}

func TestGuardianFailsClosedOnMalformedPayload(t *testing.T) {
	g := New(fakeDecider{})
	env, _ := json.Marshal(Request{
		JSONRPC: "2.0", Method: MethodToolCallRequest, ID: json.RawMessage(`4`),
		Params: Params{ACSVersion: Version, RequestID: "req-4",
			Metadata: Metadata{AgentID: "a", SessionID: "s"},
			Payload:  json.RawMessage(`"not an object"`)},
	})
	if d := decision(t, post(t, g, env)); d != DecisionDeny {
		t.Errorf("decision = %q, want deny on malformed payload", d)
	}
}

func TestGuardianMissingDeciderFailsClosed(t *testing.T) {
	g := &Guardian{} // no decider
	if d := decision(t, post(t, g, toolCallEnvelope("5", "ls"))); d != DecisionDeny {
		t.Errorf("decision = %q, want deny when no decider configured", d)
	}
}

func TestGuardianHandshakeAdvertisesCoreAndAauth(t *testing.T) {
	g := New(fakeDecider{})
	env, _ := json.Marshal(Request{JSONRPC: "2.0", Method: MethodHandshakeHello, ID: json.RawMessage(`"h"`),
		Params: Params{ACSVersion: Version, RequestID: "h", Metadata: Metadata{AgentID: "a", SessionID: "s"}}})
	var resp struct {
		Result ServerHello `json:"result"`
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/acs", strings.NewReader(string(env))))
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode hello: %v (%s)", err, rec.Body.String())
	}
	if resp.Result.NegotiatedVersion != Version {
		t.Errorf("negotiated_version = %q, want %q", resp.Result.NegotiatedVersion, Version)
	}
	if resp.Result.Identity != "aauth" {
		t.Errorf("identity_scheme = %q, want aauth", resp.Result.Identity)
	}
	foundCore := false
	for _, p := range resp.Result.Profiles {
		if p == "ACS-Core" {
			foundCore = true
		}
	}
	if !foundCore {
		t.Errorf("profiles %v missing ACS-Core", resp.Result.Profiles)
	}
}

func TestGuardianUnknownMethodReturnsMethodNotFound(t *testing.T) {
	g := New(fakeDecider{})
	env, _ := json.Marshal(Request{JSONRPC: "2.0", Method: "agbom/query", ID: json.RawMessage(`"u"`),
		Params: Params{ACSVersion: Version, RequestID: "u", Metadata: Metadata{AgentID: "a", SessionID: "s"}}})
	resp := post(t, g, env)
	if resp.Error == nil || resp.Error.Code != codeMethodNotFound {
		t.Errorf("want method-not-found error, got result=%+v error=%+v", resp.Result, resp.Error)
	}
}
