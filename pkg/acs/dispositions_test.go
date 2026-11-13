package acs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// verdictDecider answers every tool call with a fixed verdict.
type verdictDecider struct{ v Verdict }

func (d verdictDecider) DecideToolCall(ctx context.Context, env *Request, tc ToolCallRequest) (Verdict, error) {
	return d.v, nil
}

func postToolCall(t *testing.T, g *Guardian) *Result {
	t.Helper()
	body, _ := json.Marshal(&Request{
		JSONRPC: "2.0", Method: MethodToolCallRequest, ID: json.RawMessage(`1`),
		Params: Params{
			ACSVersion: Version, RequestID: "req-1",
			Metadata: Metadata{AgentID: "a", SessionID: "s"},
			Payload:  json.RawMessage(`{"tool":{"name":"t"},"arguments":{}}`),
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

func TestModifyVerdictCarriesModifications(t *testing.T) {
	mods := &Modifications{ParameterOverrides: map[string]json.RawMessage{
		"path": json.RawMessage(`"/tmp/safe"`),
	}}
	g := New(verdictDecider{Verdict{Decision: DecisionModify, Reasoning: "rewritten to a safe path", Modifications: mods}})
	res := postToolCall(t, g)
	if res.Decision != DecisionModify {
		t.Fatalf("got %s, want modify", res.Decision)
	}
	if res.Modifications == nil || string(res.Modifications.ParameterOverrides["path"]) != `"/tmp/safe"` {
		t.Fatalf("modifications not carried on the wire: %+v", res.Modifications)
	}
}

func TestModifyWithoutModificationsIsDeniedFailClosed(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionModify, Reasoning: "oops"}})
	res := postToolCall(t, g)
	if res.Decision != DecisionDeny {
		t.Fatalf("modify without modifications must deny, got %s", res.Decision)
	}
	if res.Modifications != nil {
		t.Fatal("an invalid modify must not leak a modifications object")
	}
}

func TestModifyMixingBothShapesIsDeniedFailClosed(t *testing.T) {
	// The schema's oneOf: modified_content is exclusive with structured edits.
	g := New(verdictDecider{Verdict{Decision: DecisionModify, Reasoning: "x", Modifications: &Modifications{
		ModifiedContent: "whole new payload",
		Redactions:      []Redaction{{Path: "/arguments/token"}},
	}}})
	if res := postToolCall(t, g); res.Decision != DecisionDeny {
		t.Fatalf("mixed-shape modifications must deny, got %s", res.Decision)
	}
}

func TestRedactionWithoutPathIsDeniedFailClosed(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionModify, Reasoning: "x", Modifications: &Modifications{
		Redactions: []Redaction{{Replacement: "xxx"}},
	}}})
	if res := postToolCall(t, g); res.Decision != DecisionDeny {
		t.Fatalf("redaction without a path must deny, got %s", res.Decision)
	}
}

func TestDeferVerdictCarriesDeferDetails(t *testing.T) {
	dd := &DeferDetails{
		Reason:              "pending_dependency",
		ResolutionMethod:    "human_approval",
		ResolutionTimeoutMS: 30000,
		TimeoutDecision:     DecisionDeny,
		RequiredContext:     []string{"approver_decision"},
	}
	g := New(verdictDecider{Verdict{Decision: DecisionDefer, Reasoning: "waiting on an approver", DeferDetails: dd}})
	res := postToolCall(t, g)
	if res.Decision != DecisionDefer {
		t.Fatalf("got %s, want defer", res.Decision)
	}
	if res.DeferDetails == nil || res.DeferDetails.ResolutionMethod != "human_approval" || res.DeferDetails.ResolutionTimeoutMS != 30000 {
		t.Fatalf("defer_details not carried on the wire: %+v", res.DeferDetails)
	}
}

func TestDeferWithoutDetailsIsDeniedFailClosed(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionDefer, Reasoning: "hmm"}})
	if res := postToolCall(t, g); res.Decision != DecisionDeny {
		t.Fatalf("defer without defer_details must deny, got %s", res.Decision)
	}
}

func TestDeferWithUnknownReasonIsDeniedFailClosed(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionDefer, Reasoning: "x", DeferDetails: &DeferDetails{
		Reason: "felt_like_it", ResolutionMethod: "timeout", ResolutionTimeoutMS: 1000,
	}}})
	if res := postToolCall(t, g); res.Decision != DecisionDeny {
		t.Fatalf("defer with a reason outside the schema enum must deny, got %s", res.Decision)
	}
}

func TestAllowNeverLeaksModifyOrDeferObjects(t *testing.T) {
	// A sloppy backend attaching objects to an allow must not put them on the
	// wire, where the schema does not define them for allow.
	g := New(verdictDecider{Verdict{Decision: DecisionAllow,
		Modifications: &Modifications{ModifiedContent: "x"},
		DeferDetails:  &DeferDetails{Reason: "low_confidence", ResolutionMethod: "timeout"}}})
	res := postToolCall(t, g)
	if res.Decision != DecisionAllow || res.Modifications != nil || res.DeferDetails != nil {
		t.Fatalf("allow leaked modify/defer objects: %+v", res)
	}
}
