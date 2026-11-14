package acs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postMethod(t *testing.T, g *Guardian, method string, payload string) *Result {
	t.Helper()
	body, _ := json.Marshal(&Request{
		JSONRPC: "2.0", Method: method, ID: json.RawMessage(`1`),
		Params: Params{
			ACSVersion: Version, RequestID: "req-1",
			Metadata: Metadata{AgentID: "a", SessionID: "s"},
			Payload:  json.RawMessage(payload),
		},
	})
	ts := httptest.NewServer(g)
	defer ts.Close()
	resp, err := http.Post(ts.URL, "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	var out Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Result == nil {
		t.Fatalf("no result in response (error: %+v)", out.Error)
	}
	return out.Result
}

const validAgBOM = `{
  "agbom_version": "0.1.0",
  "agent": {"agent_id": "agent-7", "name": "coder"},
  "components": [
    {"id": "m1", "type": "model", "name": "claude", "version": "5", "provider": "anthropic",
     "endpoint": "https://api.anthropic.com", "model_fields": {"context_window": 200000}},
    {"id": "t1", "type": "tool", "name": "bash", "version": "1", "provider": "host",
     "tool_fields": {"capability": "process.execute"},
     "registration_provenance": {"provenance_id": "p1", "origin": "system"}},
    {"id": "s1", "type": "skill", "name": "deploy",
     "skill_fields": {"description": "deploys", "declared_capabilities": ["process.execute"],
       "tools": ["t1"],
       "definition": {"ref": "file:///skills/deploy", "digest": {"algorithm": "sha-256", "value": "abc"}}}}
  ]
}`

// TestAgBOMSnapshotObservedAllowWithoutInventoryDecider pins that a valid
// snapshot is answered with an explicit observed allow naming the component
// count, never a method-not-found.
func TestAgBOMSnapshotObservedAllowWithoutInventoryDecider(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	res := postMethod(t, g, MethodAgBOMSnapshot, `{"agbom": `+validAgBOM+`, "trigger": "session_start"}`)
	if res.Decision != DecisionAllow {
		t.Fatalf("got %s (%s), want allow", res.Decision, res.Reasoning)
	}
	if !strings.Contains(res.Reasoning, "3 components") {
		t.Fatalf("reasoning should name the component count: %q", res.Reasoning)
	}
}

// TestAgBOMSnapshotSchemaViolationsAreFailClosedDenies pins the validation
// edges the schema requires: each malformed document is a deny, never an
// allow and never an error the shim could misread as absence.
func TestAgBOMSnapshotSchemaViolationsAreFailClosedDenies(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	cases := map[string]string{
		"missing agbom":          `{"trigger": "session_start"}`,
		"bad version":            `{"agbom": {"agbom_version": "1", "agent": {"agent_id": "a"}, "components": []}}`,
		"missing agent_id":       `{"agbom": {"agbom_version": "0.1.0", "agent": {}, "components": []}}`,
		"model without window":   `{"agbom": {"agbom_version": "0.1.0", "agent": {"agent_id": "a"}, "components": [{"id": "m", "type": "model", "name": "n", "version": "1", "provider": "p", "endpoint": "https://x"}]}}`,
		"unknown component type": `{"agbom": {"agbom_version": "0.1.0", "agent": {"agent_id": "a"}, "components": [{"id": "x", "type": "wand"}]}}`,
		"duplicate ids":          `{"agbom": {"agbom_version": "0.1.0", "agent": {"agent_id": "a"}, "components": [{"id": "t", "type": "tool", "name": "n", "version": "1", "provider": "p", "tool_fields": {"capability": "c"}}, {"id": "t", "type": "tool", "name": "n", "version": "1", "provider": "p", "tool_fields": {"capability": "c"}}]}}`,
		"bad trigger":            `{"agbom": ` + validAgBOM + `, "trigger": "whenever"}`,
		"bad provenance origin":  `{"agbom": {"agbom_version": "0.1.0", "agent": {"agent_id": "a"}, "components": [{"id": "t", "type": "tool", "name": "n", "version": "1", "provider": "p", "tool_fields": {"capability": "c"}, "registration_provenance": {"provenance_id": "p", "origin": "divination"}}]}}`,
	}
	for name, payload := range cases {
		if res := postMethod(t, g, MethodAgBOMSnapshot, payload); res.Decision != DecisionDeny {
			t.Errorf("%s: got %s, want deny", name, res.Decision)
		}
	}
}

// TestAgBOMHashIsVerifiedOverReceivedBytes pins the RECOMMENDED hash: a
// correct one passes, a wrong one is refused, and absence is fine.
func TestAgBOMHashIsVerifiedOverReceivedBytes(t *testing.T) {
	dec := json.NewDecoder(strings.NewReader(validAgBOM))
	dec.UseNumber() // the canonicalizer refuses floats; integers must stay json.Number
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	canon, err := canonicalize(doc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	doc["agbom_hash"] = hex.EncodeToString(sum[:])
	hashed, _ := json.Marshal(doc)

	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	if res := postMethod(t, g, MethodAgBOMSnapshot, `{"agbom": `+string(hashed)+`}`); res.Decision != DecisionAllow {
		t.Fatalf("correct agbom_hash refused: %s (%s)", res.Decision, res.Reasoning)
	}

	doc["agbom_hash"] = strings.Repeat("0", 64)
	tampered, _ := json.Marshal(doc)
	res := postMethod(t, g, MethodAgBOMSnapshot, `{"agbom": `+string(tampered)+`}`)
	if res.Decision != DecisionDeny || !strings.Contains(res.Reasoning, "agbom_hash") {
		t.Fatalf("wrong agbom_hash not refused: %s (%s)", res.Decision, res.Reasoning)
	}
}

// inventoryDecider gates the AgBOM hooks with a fixed verdict and records what
// it saw.
type inventoryDecider struct {
	verdictDecider
	v        Verdict
	snapshot *AgBOMSnapshot
	changed  *AgBOMChanged
}

func (d *inventoryDecider) DecideAgBOMSnapshot(_ context.Context, _ *Request, s *AgBOMSnapshot) (Verdict, error) {
	d.snapshot = s
	return d.v, nil
}

func (d *inventoryDecider) DecideAgBOMChanged(_ context.Context, _ *Request, ch *AgBOMChanged) (Verdict, error) {
	d.changed = ch
	return d.v, nil
}

// TestInventoryDeciderCanDenyASnapshot pins that a guardian MAY refuse a
// session whose component graph is banned, and that the decider receives the
// parsed document.
func TestInventoryDeciderCanDenyASnapshot(t *testing.T) {
	d := &inventoryDecider{v: Verdict{Decision: DecisionDeny, Reasoning: "banned model in component graph"}}
	g := New(d)
	res := postMethod(t, g, MethodAgBOMSnapshot, `{"agbom": `+validAgBOM+`}`)
	if res.Decision != DecisionDeny {
		t.Fatalf("got %s, want deny", res.Decision)
	}
	if d.snapshot == nil || len(d.snapshot.AgBOM.Components) != 3 {
		t.Fatal("decider did not receive the parsed snapshot")
	}
}

// TestAgBOMChangedOneOfIsStrict pins the diff-XOR-full_snapshot rule and the
// at-least-one-change rule.
func TestAgBOMChangedOneOfIsStrict(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	cases := map[string]string{
		"neither":              `{"reason": "discovery"}`,
		"both":                 `{"diff": {"removed": [{"id": "t1", "type": "tool"}]}, "full_snapshot": ` + validAgBOM + `}`,
		"empty diff":           `{"diff": {}}`,
		"removal without type": `{"diff": {"removed": [{"id": "t1"}]}}`,
		"bad reason":           `{"diff": {"removed": [{"id": "t1", "type": "tool"}]}, "reason": "entropy"}`,
	}
	for name, payload := range cases {
		if res := postMethod(t, g, MethodAgBOMChanged, payload); res.Decision != DecisionDeny {
			t.Errorf("%s: got %s, want deny", name, res.Decision)
		}
	}
	res := postMethod(t, g, MethodAgBOMChanged, `{"diff": {"removed": [{"id": "t1", "type": "tool"}]}, "reason": "component_removed"}`)
	if res.Decision != DecisionAllow {
		t.Fatalf("valid diff: got %s (%s), want allow", res.Decision, res.Reasoning)
	}
}

// TestCaseVariantAgBOMHashKeyIsRefused pins the run-5 fix: a hash under a
// case-variant key - which the struct decode would populate while the exact
// -key verification lookup missed it - is refused rather than silently
// unverified.
func TestCaseVariantAgBOMHashKeyIsRefused(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	payload := `{"agbom": {"agbom_version": "0.1.0", "agent": {"agent_id": "a"},
		"components": [], "Agbom_hash": "` + strings.Repeat("0", 64) + `"}}`
	res := postMethod(t, g, MethodAgBOMSnapshot, payload)
	if res.Decision != DecisionDeny || !strings.Contains(res.Reasoning, "case folding") {
		t.Fatalf("case-variant agbom_hash = %s (%s), want case-folding deny", res.Decision, res.Reasoning)
	}
}
