package acs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// gateOnly implements only Decider: the guardian must still answer every
// catalog hook honestly (observed allow), never method-not-found.
type gateOnly struct{}

func (gateOnly) DecideToolCall(context.Context, *Request, ToolCallRequest) (Verdict, error) {
	return Verdict{Decision: DecisionAllow}, nil
}

// hookAware also implements HookDecider.
type hookAware struct {
	gateOnly
	verdict Verdict
	err     error
	gotEnv  *Request
}

func (h *hookAware) DecideHook(_ context.Context, env *Request) (Verdict, error) {
	h.gotEnv = env
	return h.verdict, h.err
}

func postHook(t *testing.T, g *Guardian, method string, payload string) Response {
	t.Helper()
	body := fmt.Sprintf(`{"jsonrpc":"2.0","method":%q,"id":1,"params":{"acs_version":"0.1.0",`+
		`"request_id":"r1","timestamp":"2026-11-13T00:00:00Z",`+
		`"metadata":{"agent_id":"a1","session_id":"s1"},"payload":%s}}`, method, payload)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest("POST", "/acs", strings.NewReader(body)))
	var resp Response
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp
}

const validUserMessage = `{"content":[{"type":"text","value":"hello"}]}`

func TestCatalogHooksAreObservedNotMethodNotFound(t *testing.T) {
	g := New(gateOnly{})
	cases := map[string]string{
		MethodAgentTrigger:           `{"trigger_type":"user_message"}`,
		MethodUserMessage:            validUserMessage,
		MethodAgentResponse:          `{"content":[{"type":"text","value":"hi"}],"reasoning":"r"}`,
		MethodMemoryContextRetrieval: `{"results":[{"value":"v"}],"memory_store":{"name":"m","scope":"session"}}`,
		MethodKnowledgeRetrieval:     `{"query":{"value":"q"},"results":[{"value":"v","score":0.9}]}`,
		MethodMemoryStore:            `{"content":{"value":"v"},"operation":"create"}`,
		MethodToolCallResult:         `{"tool":{"name":"bash"},"exit_status":"success","outputs":[]}`,
	}
	for method, payload := range cases {
		resp := postHook(t, g, method, payload)
		if resp.Error != nil {
			t.Fatalf("%s: got RPC error %q, want observed allow", method, resp.Error.Message)
		}
		if resp.Result == nil || resp.Result.Decision != DecisionAllow {
			t.Fatalf("%s: got %+v, want allow", method, resp.Result)
		}
		if !strings.Contains(resp.Result.Reasoning, "observed") {
			t.Fatalf("%s: reasoning %q does not say it was merely observed", method, resp.Result.Reasoning)
		}
	}
}

func TestMalformedHookPayloadIsDeniedFailClosed(t *testing.T) {
	g := New(gateOnly{})
	cases := map[string]string{
		MethodUserMessage:        `{"content":[]}`,     // schema: minItems 1
		MethodAgentTrigger:       `{}`,                 // schema: trigger_type required
		MethodKnowledgeRetrieval: `{"results":[]}`,     // schema: query required
		MethodMemoryStore:        `{"memory_id":"m1"}`, // schema: content required
		MethodToolCallResult:     `"not an object"`,    // wrong type entirely
	}
	for method, payload := range cases {
		resp := postHook(t, g, method, payload)
		if resp.Result == nil || resp.Result.Decision != DecisionDeny {
			t.Fatalf("%s with invalid payload: got %+v, want deny", method, resp.Result)
		}
		if resp.Result.Reasoning == "" {
			t.Fatalf("%s: deny without reasoning", method)
		}
	}
}

func TestHookDeciderVerdictIsHonored(t *testing.T) {
	h := &hookAware{verdict: Verdict{Decision: DecisionDeny, Reasoning: "memory write refused"}}
	g := New(h)
	resp := postHook(t, g, MethodMemoryStore, `{"content":{"value":"v"}}`)
	if resp.Result == nil || resp.Result.Decision != DecisionDeny || resp.Result.Reasoning != "memory write refused" {
		t.Fatalf("got %+v, want the HookDecider's deny", resp.Result)
	}
	if h.gotEnv == nil || h.gotEnv.Method != MethodMemoryStore {
		t.Fatalf("HookDecider saw env %+v, want the memoryStore envelope", h.gotEnv)
	}
}

func TestHookDeciderErrorIsFailClosedDeny(t *testing.T) {
	g := New(&hookAware{err: fmt.Errorf("backend down")})
	resp := postHook(t, g, MethodUserMessage, validUserMessage)
	if resp.Result == nil || resp.Result.Decision != DecisionDeny {
		t.Fatalf("got %+v, want fail-closed deny on decider error", resp.Result)
	}
}

func TestUnpublishedMethodsStayMethodNotFound(t *testing.T) {
	// protocols/MCP has no published ACS payload schema in v0.1.0; answering it
	// with anything but method-not-found would be pretending to a coverage we
	// do not have.
	g := New(&hookAware{verdict: Verdict{Decision: DecisionAllow}})
	resp := postHook(t, g, "protocols/MCP", `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("got %+v, want method-not-found", resp)
	}
}

func TestHookDecodeRequiredFields(t *testing.T) {
	mk := func(method, payload string) *Request {
		return &Request{Method: method, Params: Params{Payload: json.RawMessage(payload)}}
	}
	if _, err := mk(MethodKnowledgeRetrieval, `{"query":{"value":"q"}}`).Hook(); err == nil {
		t.Fatal("knowledgeRetrieval without results decoded")
	}
	if _, err := mk(MethodMemoryContextRetrieval, `{}`).Hook(); err == nil {
		t.Fatal("memoryContextRetrieval without results decoded")
	}
	p, err := mk(MethodMemoryStore, `{"content":{"value":{"k":1}},"operation":"delete","memory_store":{"name":"notes","scope":"user"}}`).Hook()
	if err != nil {
		t.Fatalf("valid memoryStore refused: %v", err)
	}
	ms, ok := p.(MemoryStorePayload)
	if !ok || ms.Operation != "delete" || ms.MemoryStore.Scope != "user" {
		t.Fatalf("memoryStore decoded wrong: %+v", p)
	}
}
