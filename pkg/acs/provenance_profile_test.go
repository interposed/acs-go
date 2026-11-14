package acs

import (
	"strings"
	"testing"
)

// TestProvenanceProfileDeniesUnlabeledData pins the strict variants: with
// RequireProvenance, a tool call whose arguments carry no provenance and a
// memory store whose content carries none are denied; fully labeled payloads
// pass through to the decider; and without the profile the base schemas keep
// deciding (the same unlabeled payloads are fine).
func TestProvenanceProfileDeniesUnlabeledData(t *testing.T) {
	strict := New(verdictDecider{Verdict{Decision: DecisionAllow, Reasoning: "fine"}})
	strict.RequireProvenance = true

	plainArgs := `{"tool":{"name":"writer"},"capability":"filesystem.write","arguments":{"path":{"value":"/tmp/x"}}}`
	if res := postMethod(t, strict, MethodToolCallRequest, plainArgs); res.Decision != DecisionDeny ||
		!strings.Contains(res.Reasoning, "ACS-Provenance") {
		t.Fatalf("unlabeled argument = %s (%s), want provenance deny", res.Decision, res.Reasoning)
	}
	labeledArgs := `{"tool":{"name":"writer"},"capability":"filesystem.write","arguments":{
		"path":{"value":"/tmp/x","provenance":{"provenance_id":"p1","origin":"user_input"}}}}`
	if res := postMethod(t, strict, MethodToolCallRequest, labeledArgs); res.Decision != DecisionAllow {
		t.Fatalf("labeled argument = %s (%s), want the decider's allow", res.Decision, res.Reasoning)
	}

	plainStore := `{"content":{"value":"remember this"}}`
	if res := postMethod(t, strict, MethodMemoryStore, plainStore); res.Decision != DecisionDeny {
		t.Fatalf("unlabeled memory store = %s, want deny", res.Decision)
	}
	labeledStore := `{"content":{"value":"remember this","provenance":{"provenance_id":"p2","origin":"agent_generated"}}}`
	if res := postMethod(t, strict, MethodMemoryStore, labeledStore); res.Decision != DecisionAllow {
		t.Fatalf("labeled memory store = %s (%s), want allow", res.Decision, res.Reasoning)
	}

	// An invalid provenance object is as unlabeled as a missing one.
	badOrigin := `{"content":{"value":"x","provenance":{"provenance_id":"p","origin":"divination"}}}`
	if res := postMethod(t, strict, MethodMemoryStore, badOrigin); res.Decision != DecisionDeny {
		t.Fatalf("invalid provenance = %s, want deny", res.Decision)
	}

	base := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	if res := postMethod(t, base, MethodToolCallRequest, plainArgs); res.Decision != DecisionAllow {
		t.Fatalf("ACS-Core must keep validating the base schema: %s", res.Decision)
	}
}

// TestProvenanceProfileContentHooks pins the content-item variants: every
// user-message item needs type + value + provenance.
func TestProvenanceProfileContentHooks(t *testing.T) {
	strict := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	strict.RequireProvenance = true
	plain := `{"content":[{"type":"text","value":"hello"}]}`
	if res := postMethod(t, strict, MethodUserMessage, plain); res.Decision != DecisionDeny {
		t.Fatalf("unlabeled content = %s, want deny", res.Decision)
	}
	labeled := `{"content":[{"type":"text","value":"hello","provenance":{"provenance_id":"p","origin":"user_input"}}]}`
	if res := postMethod(t, strict, MethodUserMessage, labeled); res.Decision != DecisionAllow {
		t.Fatalf("labeled content = %s (%s), want allow", res.Decision, res.Reasoning)
	}
}

// TestCaseVariantKeysAreRefusedByTheStrictGate pins the run-5 fix for the
// decoder-identity bypass: a gated member spelled with different case - which
// the consumer's struct decode would still read - is refused outright, in
// both the duplicate and the variant-only spellings.
func TestCaseVariantKeysAreRefusedByTheStrictGate(t *testing.T) {
	strict := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	strict.RequireProvenance = true
	cases := map[string][2]string{
		"variant Arguments": {MethodToolCallRequest, `{"tool":{"name":"t"},"Arguments":{"cmd":{"value":"x"}},"arguments":{}}`},
		"variant Content":   {MethodUserMessage, `{"Content":[{"type":"text","value":"hello"}],"content":[{"type":"text","value":"h","provenance":{"provenance_id":"p","origin":"user_input"}}]}`},
		"variant Results":   {MethodKnowledgeRetrieval, `{"query":{"value":"q","provenance":{"provenance_id":"p","origin":"user_input"}},"results":[],"Results":[{"value":"leak"}]}`},
	}
	for name, mc := range cases {
		if res := postMethod(t, strict, mc[0], mc[1]); res.Decision != DecisionDeny {
			t.Errorf("%s: got %s, want deny", name, res.Decision)
		}
	}
}

// TestStrictSupersetRefusesUnlabelableMembers pins the run-6 fix: the
// documented superset beyond the published variants - free-form members that
// cannot carry labels are refused, and the memory-context query must be
// labeled like the knowledge query.
func TestStrictSupersetRefusesUnlabelableMembers(t *testing.T) {
	strict := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	strict.RequireProvenance = true
	refused := map[string][2]string{
		"raw_command":          {MethodToolCallRequest, `{"tool":{"name":"t"},"raw_command":"do things","arguments":{}}`},
		"intent":               {MethodToolCallRequest, `{"tool":{"name":"t"},"intent":{"goal":"g"},"arguments":{}}`},
		"memoryStore metadata": {MethodMemoryStore, `{"content":{"value":"x","provenance":{"provenance_id":"p","origin":"agent_generated"}},"metadata":{"k":"v"}}`},
		"response reasoning":   {MethodAgentResponse, `{"reasoning":"because","content":[{"type":"text","value":"h","provenance":{"provenance_id":"p","origin":"agent_generated"}}]}`},
		"unlabeled mem query":  {MethodMemoryContextRetrieval, `{"query":{"value":"find secrets"},"results":[]}`},
	}
	for name, mc := range refused {
		if res := postMethod(t, strict, mc[0], mc[1]); res.Decision != DecisionDeny {
			t.Errorf("%s: got %s, want deny", name, res.Decision)
		}
	}
	// Labeled mem-context query passes; base (non-profile) deployments are untouched.
	ok := `{"query":{"value":"q","provenance":{"provenance_id":"p","origin":"user_input"}},"results":[]}`
	if res := postMethod(t, strict, MethodMemoryContextRetrieval, ok); res.Decision != DecisionAllow {
		t.Fatalf("labeled query = %s (%s), want allow", res.Decision, res.Reasoning)
	}
	base := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	if res := postMethod(t, base, MethodToolCallRequest, `{"tool":{"name":"t"},"raw_command":"ls","arguments":{}}`); res.Decision != DecisionAllow {
		t.Fatalf("ACS-Core must keep accepting raw_command: %s", res.Decision)
	}
}
