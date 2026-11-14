package acs

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestOCSFStepClassesMatchTheNormativeTable pins the rows most likely to be
// gotten wrong, including the one our own kernel sink differed on:
// toolCallRequest is Process Activity 1007, not an application catch-all.
func TestOCSFStepClassesMatchTheNormativeTable(t *testing.T) {
	cases := map[string]OCSFClass{
		"steps/toolCallRequest":    {1007, "Process Activity", 0},
		"steps/toolCallResult":     {1007, "Process Activity", 0},
		"steps/sessionStart":       {3002, "Authentication", 1},
		"steps/sessionEnd":         {3002, "Authentication", 2},
		"steps/memoryStore":        {6005, "Datastore Activity", 0},
		"steps/skillLoad":          {1005, "Module Activity", 1},
		"agbom/snapshot":           {5001, "Device Inventory Info", 2},
		"steps/knowledgeRetrieval": {6005, "Datastore Activity", 0},
	}
	for method, want := range cases {
		got, ok := OCSFStepClass(method)
		if !ok || got != want {
			t.Errorf("%s = %+v (ok=%v), want %+v", method, got, ok, want)
		}
	}
	if _, ok := OCSFStepClass("steps/imagined"); ok {
		t.Error("unknown method must not map to a class")
	}
}

func decisionEnv(method string) *Request {
	return &Request{
		JSONRPC: "2.0", Method: method,
		Params: Params{
			RequestID: "r1",
			Metadata:  Metadata{AgentID: "agent-7", SessionID: "sess-1"},
			Payload:   json.RawMessage(`{"tool":{"name":"bash"},"capability":"process.execute","arguments":{}}`),
		},
	}
}

// TestOCSFDenyIsAnAlertingDetectionFinding pins the normative decision shape
// for a deny: class 2004, severity 4, action 2 Denied, disposition 2 Blocked,
// is_alert, security_control profile, correlation uid, tool name in evidences.
func TestOCSFDenyIsAnAlertingDetectionFinding(t *testing.T) {
	res := &Result{RequestID: "r1", Decision: DecisionDeny, Reasoning: "blocked by policy",
		PolicyReferences: []PolicyRef{{PolicyID: "pol-1", RuleID: "exec.deny"}, {}}}
	rec := OCSFDecisionRecord(decisionEnv(MethodToolCallRequest), res)
	for k, want := range map[string]any{
		"class_uid": OCSFClassDetectionFinding, "severity_id": 4,
		"action_id": 2, "action": "Denied",
		"disposition_id": 2, "disposition": "Blocked", "is_alert": true,
	} {
		if rec[k] != want {
			t.Errorf("%s = %v, want %v", k, rec[k], want)
		}
	}
	md := rec["metadata"].(map[string]any)
	if md["correlation_uid"] != "sess-1:r1" {
		t.Errorf("correlation_uid = %v, want sess-1:r1", md["correlation_uid"])
	}
	if md["profiles"].([]string)[0] != "security_control" {
		t.Error("decision finding must list the security_control profile")
	}
	ev := rec["evidences"].([]any)[0].(map[string]any)
	if ev["api"].(map[string]any)["operation"] != "bash" {
		t.Error("toolCallRequest decision must carry the tool name as api.operation")
	}
	// A policy reference with neither id nor name is an authorizations entry
	// with no policy object, so positions line up.
	auths := rec["authorizations"].([]any)
	if len(auths) != 2 {
		t.Fatalf("authorizations len = %d, want 2", len(auths))
	}
	if _, has := auths[1].(map[string]any)["policy"]; has {
		t.Error("empty policy reference must yield an entry with no policy object")
	}
}

// TestOCSFAllowIsQuietApplicationLifecycle pins the allow path: 6002,
// severity 1, and the decision facts still under unmapped.acs.
func TestOCSFAllowIsQuietApplicationLifecycle(t *testing.T) {
	rec := OCSFDecisionRecord(decisionEnv(MethodToolCallRequest), &Result{RequestID: "r1", Decision: DecisionAllow})
	if rec["class_uid"] != OCSFClassApplicationLifecycle || rec["severity_id"] != 1 {
		t.Fatalf("allow = class %v severity %v, want 6002 / 1", rec["class_uid"], rec["severity_id"])
	}
	if _, alerted := rec["is_alert"]; alerted {
		t.Error("an allow emitted as 6002 carries no is_alert")
	}
	acsf := rec["unmapped"].(map[string]any)["acs"].(map[string]any)
	if acsf["decision"] != "allow" || acsf["session_id"] != "sess-1" {
		t.Errorf("unmapped.acs = %v, want decision/session join fields", acsf)
	}
}

// TestOCSFAskAndDeferShare99AndAlert pins that ask and defer take 99 in both
// id fields, carry the ACS name as the caption, and alert; modify takes
// action 4 Modified and does not alert.
func TestOCSFAskAndDeferShare99AndAlert(t *testing.T) {
	for _, d := range []Decision{DecisionAsk, DecisionDefer} {
		rec := OCSFDecisionRecord(decisionEnv(MethodToolCallRequest), &Result{RequestID: "r1", Decision: d})
		if rec["action_id"] != 99 || rec["disposition_id"] != 99 {
			t.Errorf("%s ids = %v/%v, want 99/99", d, rec["action_id"], rec["disposition_id"])
		}
		if rec["action"] != string(d) || rec["disposition"] != string(d) {
			t.Errorf("%s captions = %v/%v, want the ACS name", d, rec["action"], rec["disposition"])
		}
		if rec["is_alert"] != true || rec["severity_id"] != 3 {
			t.Errorf("%s must alert at severity 3", d)
		}
	}
	rec := OCSFDecisionRecord(decisionEnv(MethodToolCallRequest), &Result{RequestID: "r1", Decision: DecisionModify})
	if rec["action_id"] != 4 || rec["action"] != "Modified" || rec["is_alert"] != false || rec["severity_id"] != 2 {
		t.Errorf("modify = action %v %v alert %v severity %v, want 4 Modified false 2",
			rec["action_id"], rec["action"], rec["is_alert"], rec["severity_id"])
	}
}

// TestOTelNamesMatchTheNormativeTable pins the span names and the decision
// event, including the parallel policy arrays rule.
func TestOTelNamesMatchTheNormativeTable(t *testing.T) {
	for method, want := range map[string]string{
		"steps/toolCallRequest": "gen_ai.tool.call",
		"steps/toolCallResult":  "gen_ai.tool.result",
		"steps/memoryStore":     "acs.memory.store",
		"agbom/snapshot":        "acs.agbom",
	} {
		if got, ok := OTelSpanName(method); !ok || got != want {
			t.Errorf("%s = %q, want %q", method, got, want)
		}
	}
	attrs := OTelDecisionEvent(&Result{RequestID: "r1", Decision: DecisionDeny, Reasoning: "no",
		PolicyReferences: []PolicyRef{{PolicyID: "p1", RuleID: "r9"}, {PolicyName: "named-only"}}})
	if attrs["acs.decision"] != "deny" || attrs["acs.reasoning"] != "no" {
		t.Errorf("decision event attrs wrong: %v", attrs)
	}
	ids := attrs["acs.policy.ids"].([]string)
	rules := attrs["acs.policy.rule_ids"].([]string)
	if len(ids) != 2 || ids[1] != "" || rules[0] != "r9" {
		t.Errorf("policy arrays must parallel policy_references with empty-string gaps: ids=%v rules=%v", ids, rules)
	}
	// Absent source fields are omitted, not emitted empty.
	bare := OTelDecisionEvent(&Result{RequestID: "r1", Decision: DecisionAllow})
	if _, has := bare["acs.reason_codes"]; has {
		t.Error("reason_codes must be omitted when the response carries none")
	}
}

// TestGuardianTraceStreamEmitsStepAndDecision pins the wire-level behavior:
// with a Trace writer set, one denied tool call produces exactly two JSON
// lines - the step event in class 1007 and the decision finding in 2004 -
// and the verdict itself is unchanged.
func TestGuardianTraceStreamEmitsStepAndDecision(t *testing.T) {
	var buf strings.Builder
	g := New(verdictDecider{Verdict{Decision: DecisionDeny, Reasoning: "no"}})
	g.Trace = &buf
	if res := postToolCall(t, g); res.Decision != DecisionDeny {
		t.Fatalf("decision = %s, want deny", res.Decision)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("trace lines = %d, want 2 (step + decision)", len(lines))
	}
	var step, dec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &step); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &dec); err != nil {
		t.Fatal(err)
	}
	if step["class_uid"].(float64) != 1007 {
		t.Errorf("step class = %v, want 1007 Process Activity", step["class_uid"])
	}
	if dec["class_uid"].(float64) != 2004 || dec["disposition"] != "Blocked" {
		t.Errorf("decision = class %v disposition %v, want 2004 Blocked", dec["class_uid"], dec["disposition"])
	}
	if step["metadata"].(map[string]any)["correlation_uid"] != dec["metadata"].(map[string]any)["correlation_uid"] {
		t.Error("step and decision must share one correlation_uid")
	}
}

// TestProtocolDecisionsNowReachTheTraceStream pins the run-5 fix: a protocol
// deny emits exactly its decision record (no invented step class), so the
// sender's choice of wrapping no longer decides whether denies reach the
// SIEM; and a wire-layer signature rejection on the gate is traced too.
func TestProtocolDecisionsNowReachTheTraceStream(t *testing.T) {
	var buf strings.Builder
	g := New(&protoDecider{v: Verdict{Decision: DecisionDeny, Reasoning: "no"}})
	g.Trace = &buf
	postBody(t, g, mcpToolsCall)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("protocol deny trace lines = %d, want exactly 1 (decision only)", len(lines))
	}
	var dec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &dec); err != nil {
		t.Fatal(err)
	}
	if dec["class_uid"].(float64) != 2004 || dec["is_alert"] != true {
		t.Errorf("protocol deny = %v, want alerting Detection Finding", dec)
	}

	// Signature-rejected gate request: refused fail-closed AND traced.
	buf.Reset()
	refusals := 0
	g2 := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	g2.Trace = &buf
	g2.HMACKeys = testKeys
	g2.RequireSignature = true
	g2.OnRefused = func(env *Request, reason string) { refusals++ }
	if res := postToolCall(t, g2); res.Decision != DecisionDeny {
		t.Fatalf("unsigned gate request = %s, want deny", res.Decision)
	}
	if got := strings.Count(buf.String(), "\n"); got != 2 {
		t.Errorf("signature-rejected deny trace lines = %d, want 2 (step + decision)", got)
	}
	if refusals != 1 {
		t.Errorf("OnRefused calls = %d, want 1", refusals)
	}
}

// TestCorrelationUIDIsInjective pins the run-5 fix: a ':' smuggled into one
// id can no longer alias another session's correlation chain, while
// well-formed uuid pairs keep the normative <session>:<request> shape.
func TestCorrelationUIDIsInjective(t *testing.T) {
	if CorrelationUID("sess:victim", "req-1") == CorrelationUID("sess", "victim:req-1") {
		t.Fatal("correlation uids still collide across (session, request) pairs")
	}
	if got := CorrelationUID("5b7a6e2a-6a2e-4b7a-9f2e-6a6d2e6a9a22", "req-1"); got != "5b7a6e2a-6a2e-4b7a-9f2e-6a6d2e6a9a22:req-1" {
		t.Errorf("well-formed ids must keep the normative shape, got %q", got)
	}
}
