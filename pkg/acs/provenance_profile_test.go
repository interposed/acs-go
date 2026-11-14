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
