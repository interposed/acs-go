package acs

import (
	"strings"
	"testing"
)

// TestEveryPreDispatchRefusalFiresOnRefused pins the run-6 fix: the jsonrpc
// version refusal and the unknown-method refusal are recorded through
// OnRefused like the size, parse, and signature refusals - no record-free
// probe channel remains at the wire layer.
func TestEveryPreDispatchRefusalFiresOnRefused(t *testing.T) {
	var reasons []string
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	g.OnRefused = func(env *Request, reason string) { reasons = append(reasons, reason) }

	postBody(t, g, `{"jsonrpc":"1.0","method":"steps/toolCallRequest","id":1,"params":{}}`)
	postBody(t, g, `{"jsonrpc":"2.0","method":"steps/imagined","id":2,"params":{}}`)

	if len(reasons) != 2 {
		t.Fatalf("OnRefused calls = %d (%v), want 2", len(reasons), reasons)
	}
	if !strings.Contains(reasons[0], "version") || !strings.Contains(reasons[1], "method not implemented") {
		t.Fatalf("reasons = %v", reasons)
	}
}
