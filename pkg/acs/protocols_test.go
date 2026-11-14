package acs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// protoDecider records the protocol calls it receives and answers fixed.
type protoDecider struct {
	verdictDecider
	v   Verdict
	mcp *MCPCall
	a2a *A2ACall
}

func (d *protoDecider) DecideMCP(_ context.Context, _ *Request, c *MCPCall) (Verdict, error) {
	d.mcp = c
	return d.v, nil
}

func (d *protoDecider) DecideA2A(_ context.Context, _ *Request, c *A2ACall) (Verdict, error) {
	d.a2a = c
	return d.v, nil
}

// postRaw posts a hand-built JSON-RPC body (the protocol wrappings do not use
// the ACS Params shape, so the typed helper cannot build them).
func postBody(t *testing.T, g *Guardian, body string) *Response {
	t.Helper()
	ts := httptest.NewServer(g)
	defer ts.Close()
	resp, err := http.Post(ts.URL, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	var out Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return &out
}

const mcpToolsCall = `{"jsonrpc":"2.0","id":70,"method":"protocols/MCP/tools/call",
 "params":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Barcelona"}}}}`

// TestMCPToolsCallRoutesToTheProtocolDecider pins the documented wrapping:
// the MCP message rides verbatim as params, the decider sees the MCP method
// and the tool call, and the answer is the normative result envelope.
func TestMCPToolsCallRoutesToTheProtocolDecider(t *testing.T) {
	d := &protoDecider{v: Verdict{Decision: DecisionAllow, Reasoning: "weather is fine"}}
	g := New(d)
	out := postBody(t, g, mcpToolsCall)
	if out.Result == nil || out.Result.Decision != DecisionAllow {
		t.Fatalf("result = %+v, want allow", out.Result)
	}
	if d.mcp == nil || d.mcp.Method != "tools/call" {
		t.Fatalf("decider saw %+v, want tools/call", d.mcp)
	}
	tc, ok := d.mcp.ToolCall()
	if !ok || tc.Name != "get_weather" {
		t.Fatalf("tool call = %+v ok=%v, want get_weather", tc, ok)
	}
}

// TestProtocolsWithoutDeciderAreDeniedFailClosed pins that MCP and A2A are
// enforcement surfaces: a guardian with no ProtocolDecider denies them, never
// silently allows and never pretends method-not-found while traffic flows.
func TestProtocolsWithoutDeciderAreDeniedFailClosed(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	out := postBody(t, g, mcpToolsCall)
	if out.Result == nil || out.Result.Decision != DecisionDeny {
		t.Fatalf("MCP without decider = %+v, want deny", out.Result)
	}
	a2a := `{"jsonrpc":"2.0","id":1,"method":"message/send",
	 "params":{"payload":{"jsonrpc":"2.0","id":1,"method":"message/send","params":{}}}}`
	out = postBody(t, g, a2a)
	if out.Result == nil || out.Result.Decision != DecisionDeny {
		t.Fatalf("A2A without decider = %+v, want deny", out.Result)
	}
}

// TestMCPMethodMismatchIsDenied pins the label/message agreement check: an
// outer method wrapping a different inner method is a bypass attempt, not a
// formatting quirk.
func TestMCPMethodMismatchIsDenied(t *testing.T) {
	d := &protoDecider{v: Verdict{Decision: DecisionAllow}}
	g := New(d)
	body := `{"jsonrpc":"2.0","id":1,"method":"protocols/MCP/tools/call",
	 "params":{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{}}}`
	out := postBody(t, g, body)
	if out.Result == nil || out.Result.Decision != DecisionDeny {
		t.Fatalf("mismatched wrapping = %+v, want deny", out.Result)
	}
	if d.mcp != nil {
		t.Fatal("a mismatched wrapping must never reach the decider")
	}
}

// TestA2ACarriesTheCounterpartURL pins the A2A wrapping: payload + context,
// with the governed network target extracted from the to-card.
func TestA2ACarriesTheCounterpartURL(t *testing.T) {
	d := &protoDecider{v: Verdict{Decision: DecisionDeny, Reasoning: "egress denied"}}
	g := New(d)
	body := `{"jsonrpc":"2.0","id":1,"method":"message/send",
	 "params":{
	   "payload":{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{}}},
	   "context":{"to":{"agent":{"name":"Cake Baker","url":"https://api.cakebaker.com/v1"},"role":"server"}}}}`
	out := postBody(t, g, body)
	if out.Result == nil || out.Result.Decision != DecisionDeny {
		t.Fatalf("result = %+v, want the decider's deny", out.Result)
	}
	if d.a2a == nil || d.a2a.CounterpartURL() != "https://api.cakebaker.com/v1" {
		t.Fatalf("a2a call = %+v, want the counterpart url", d.a2a)
	}
}

// TestA2AWithoutPayloadIsDenied pins the required wrapped message.
func TestA2AWithoutPayloadIsDenied(t *testing.T) {
	g := New(&protoDecider{v: Verdict{Decision: DecisionAllow}})
	out := postBody(t, g, `{"jsonrpc":"2.0","id":1,"method":"tasks/cancel","params":{"reasoning":"please"}}`)
	if out.Result == nil || out.Result.Decision != DecisionDeny {
		t.Fatalf("payload-less A2A = %+v, want deny", out.Result)
	}
}

// TestA2AFromOnlyContextIsNotACounterpart pins the run-5 fix: the from-card
// never substitutes for a missing counterpart, so a From-only context yields
// no URL and the decider's fail-closed hold, not an egress decision about the
// sender's own card.
func TestA2AFromOnlyContextIsNotACounterpart(t *testing.T) {
	d := &protoDecider{v: Verdict{Decision: DecisionDeny}}
	g := New(d)
	body := `{"jsonrpc":"2.0","id":1,"method":"message/send",
	 "params":{
	   "payload":{"jsonrpc":"2.0","id":1,"method":"message/send","params":{}},
	   "context":{"from":{"agent":{"url":"https://api.example.com/"},"role":"client"}}}}`
	postBody(t, g, body)
	if d.a2a == nil || d.a2a.CounterpartURL() != "" {
		t.Fatalf("from-only context yielded counterpart %q, want empty (fail-closed hold)", d.a2a.CounterpartURL())
	}
}

// TestProtocolsDeniedUnderProvenanceProfile pins the run-5 fix: a guardian
// claiming ACS-Provenance refuses the protocol wrappings outright, because
// they structurally cannot carry the labels the profile requires.
func TestProtocolsDeniedUnderProvenanceProfile(t *testing.T) {
	d := &protoDecider{v: Verdict{Decision: DecisionAllow}}
	g := New(d)
	g.RequireProvenance = true
	out := postBody(t, g, mcpToolsCall)
	if out.Result == nil || out.Result.Decision != DecisionDeny ||
		!strings.Contains(out.Result.Reasoning, "provenance") {
		t.Fatalf("MCP under the provenance profile = %+v, want provenance deny", out.Result)
	}
	if d.mcp != nil {
		t.Fatal("the wrapping must never reach the decider under the profile")
	}
}
