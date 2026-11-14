package acs

// Trace: the normative ACS -> OCSF and ACS -> OpenTelemetry mappings
// (trace/ocsf-mapping.json, trace/otel-mapping.json, v0.1.0 integration
// branch). Conformance requires the class UIDs, severity rules, span names,
// and attribute names verbatim, so they live here as tables with builders a
// deployment can emit directly. Class UIDs and names are OCSF 1.9.0.
//
// Decisions are Detection Finding (2004) events - except allow, which goes to
// Application Lifecycle (6002) with severity 1 unless a deployment elects
// finding symmetry. Only the Observed Agent sees the enforced outcome
// (Specification 6.4): an action_id of 2 (Denied) never proves the action was
// blocked, which is exactly why this stack pairs the trace with a kernel floor.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"time"
)

// OCSFClass is one row of the step_to_class table.
type OCSFClass struct {
	ClassUID   int
	ClassName  string
	ActivityID int // 0 = the mapping leaves it open
}

// Decision event classes.
const (
	OCSFClassDetectionFinding     = 2004
	OCSFClassApplicationLifecycle = 6002
)

// ocsfStepClass is the normative step_to_class table, verbatim.
var ocsfStepClass = map[string]OCSFClass{
	"steps/sessionStart":           {3002, "Authentication", 1},
	"steps/sessionEnd":             {3002, "Authentication", 2},
	"steps/userMessage":            {6002, "Application Lifecycle", 0},
	"steps/agentResponse":          {6002, "Application Lifecycle", 0},
	"steps/agentTrigger":           {6002, "Application Lifecycle", 0},
	"steps/turnStart":              {6002, "Application Lifecycle", 0},
	"steps/turnEnd":                {6002, "Application Lifecycle", 0},
	"steps/toolCallRequest":        {1007, "Process Activity", 0},
	"steps/toolCallResult":         {1007, "Process Activity", 0},
	"steps/knowledgeRetrieval":     {6005, "Datastore Activity", 0},
	"steps/memoryStore":            {6005, "Datastore Activity", 0},
	"steps/memoryContextRetrieval": {6005, "Datastore Activity", 0},
	"steps/preCompact":             {6005, "Datastore Activity", 99},
	"steps/postCompact":            {6005, "Datastore Activity", 99},
	"steps/subagentStart":          {3002, "Authentication", 1},
	"steps/subagentStop":           {3002, "Authentication", 2},
	"steps/skillRegister":          {5001, "Device Inventory Info", 2},
	"steps/skillLoad":              {1005, "Module Activity", 1},
	"steps/skillUnload":            {1005, "Module Activity", 2},
	"agbom/snapshot":               {5001, "Device Inventory Info", 2},
	"agbom/changed":                {5001, "Device Inventory Info", 2},
}

// OCSFStepClass returns the normative OCSF class for an ACS step method.
func OCSFStepClass(method string) (OCSFClass, bool) {
	c, ok := ocsfStepClass[method]
	return c, ok
}

// The decision tables, verbatim. 99 is OCSF "Other": the attribute beside the
// id then carries the ACS disposition name, which is why action and
// disposition are required beside their ids (ask and defer share 99 in both).
var (
	ocsfSeverity      = map[Decision]int{DecisionAllow: 1, DecisionModify: 2, DecisionAsk: 3, DecisionDefer: 3, DecisionDeny: 4}
	ocsfActionID      = map[Decision]int{DecisionAllow: 1, DecisionDeny: 2, DecisionModify: 4, DecisionAsk: 99, DecisionDefer: 99}
	ocsfDispositionID = map[Decision]int{DecisionAllow: 1, DecisionDeny: 2, DecisionModify: 99, DecisionAsk: 99, DecisionDefer: 99}
	ocsfIsAlert       = map[Decision]bool{DecisionAllow: false, DecisionDeny: true, DecisionModify: false, DecisionAsk: true, DecisionDefer: true}
	ocsfActionCaption = map[int]string{1: "Allowed", 2: "Denied", 4: "Modified"}
	ocsfDispCaption   = map[int]string{1: "Allowed", 2: "Blocked"}
)

// CorrelationUID is the metadata.correlation_uid every step and decision event
// carries: <session_id>:<request_id>, because SIEM content reads native
// fields and not unmapped. Both components are percent-escaped (QueryEscape, which escapes ":") so the join is
// injective over hostile inputs: the ids are free-form sender strings, and a
// ":" smuggled into one would otherwise let CorrelationUID("sess:victim",
// "r") collide with CorrelationUID("sess", "victim:r") and thread a sender's
// records into another session's correlation chain (audit finding run-5
// acs-go:trace:claimed-identity-only-and-ambiguous-correlation-uid). A
// well-formed uuid pair is unchanged by the escaping, so the normative
// format is preserved for conformant senders.
func CorrelationUID(sessionID, requestID string) string {
	return url.QueryEscape(sessionID) + ":" + url.QueryEscape(requestID)
}

// OCSFDecisionRecord renders one decision as its normative OCSF event, from
// the gated request's envelope and the result the guardian returned. An allow
// is Application Lifecycle (6002) with severity 1; every other disposition is
// a Detection Finding (2004) with the security_control profile, the
// action/disposition ids and captions, is_alert per the alert table, the
// decision facts under unmapped.acs, and evidences carrying the agent and
// session (plus api.operation = the tool name only when the gated step is one
// of the two tool-call hooks).
func OCSFDecisionRecord(env *Request, res *Result) map[string]any {
	sessionID := env.Params.Metadata.SessionID
	requestID := res.RequestID
	acsFields := map[string]any{
		"request_id": requestID,
		"session_id": sessionID,
		"decision":   string(res.Decision),
		// The agent and session ids this record carries (here and in the
		// native evidences fields the mapping requires) are the envelope's
		// SELF-DECLARED metadata, not a verified principal - the guardian's
		// identity resolution lives behind the Decider seam and does not
		// reach this layer. Say so in-band rather than let a SOC read the
		// native fields as authoritative (run-5 finding, trace half of
		// run-4's attribution fix).
		"identity_claimed": true,
	}
	if res.Reasoning != "" {
		acsFields["reasoning"] = res.Reasoning
	}
	if len(res.ReasonCodes) > 0 {
		acsFields["reason_codes"] = res.ReasonCodes
	}
	if len(res.PolicyReferences) > 0 {
		acsFields["policy_references"] = res.PolicyReferences
	}
	rec := map[string]any{
		"time":        time.Now().UnixMilli(),
		"severity_id": ocsfSeverity[res.Decision],
		"metadata": map[string]any{
			"correlation_uid": CorrelationUID(sessionID, requestID),
		},
		"unmapped": map[string]any{"acs": acsFields},
	}
	if res.Decision == DecisionAllow {
		rec["class_uid"] = OCSFClassApplicationLifecycle
		rec["class_name"] = "Application Lifecycle"
		return rec
	}
	actionID := ocsfActionID[res.Decision]
	dispID := ocsfDispositionID[res.Decision]
	action, ok := ocsfActionCaption[actionID]
	if !ok {
		action = string(res.Decision)
	}
	disp, ok := ocsfDispCaption[dispID]
	if !ok {
		disp = string(res.Decision)
	}
	rec["class_uid"] = OCSFClassDetectionFinding
	rec["class_name"] = "Detection Finding"
	rec["action_id"] = actionID
	rec["action"] = action
	rec["disposition_id"] = dispID
	rec["disposition"] = disp
	rec["is_alert"] = ocsfIsAlert[res.Decision]
	rec["metadata"].(map[string]any)["profiles"] = []string{"security_control"}
	finding := map[string]any{
		"title": fmt.Sprintf("ACS %s: %s", res.Decision, env.Method),
	}
	if res.Reasoning != "" {
		finding["desc"] = res.Reasoning
	}
	rec["finding_info"] = finding
	evidence := map[string]any{
		"ai_agent": map[string]any{"uid": env.Params.Metadata.AgentID},
		"actor":    map[string]any{"session": map[string]any{"uid": sessionID}},
	}
	if env.Method == MethodToolCallRequest || env.Method == MethodToolCallResult {
		var p struct {
			Tool struct {
				Name string `json:"name"`
			} `json:"tool"`
		}
		if json.Unmarshal(env.Params.Payload, &p) == nil && p.Tool.Name != "" {
			evidence["api"] = map[string]any{"operation": p.Tool.Name}
		}
	}
	rec["evidences"] = []any{evidence}
	if len(res.PolicyReferences) > 0 {
		auths := make([]any, 0, len(res.PolicyReferences))
		for _, pr := range res.PolicyReferences {
			// An entry with neither id nor name MUST be an authorizations
			// entry with no policy object, so positions still line up.
			if pr.PolicyID == "" && pr.PolicyName == "" {
				auths = append(auths, map[string]any{})
				continue
			}
			pol := map[string]any{}
			if pr.PolicyID != "" {
				pol["uid"] = pr.PolicyID
			}
			if pr.PolicyName != "" {
				pol["name"] = pr.PolicyName
			}
			auths = append(auths, map[string]any{"policy": pol})
		}
		rec["authorizations"] = auths
	}
	return rec
}

// OCSFStepRecord renders a step envelope as its normative OCSF step event:
// the step_to_class row plus the join fields every step event carries.
func OCSFStepRecord(env *Request) (map[string]any, bool) {
	c, ok := ocsfStepClass[env.Method]
	if !ok {
		return nil, false
	}
	rec := map[string]any{
		"time":       time.Now().UnixMilli(),
		"class_uid":  c.ClassUID,
		"class_name": c.ClassName,
		"metadata": map[string]any{
			"correlation_uid": CorrelationUID(env.Params.Metadata.SessionID, env.Params.RequestID),
		},
		"unmapped": map[string]any{"acs": map[string]any{
			"request_id": env.Params.RequestID,
			"session_id": env.Params.Metadata.SessionID,
		}},
	}
	if c.ActivityID != 0 {
		rec["activity_id"] = c.ActivityID
	}
	return rec, true
}

// otelSpanName is the normative step_to_span table's span names, verbatim.
var otelSpanName = map[string]string{
	"steps/sessionStart":           "acs.session",
	"steps/agentTrigger":           "acs.agent.trigger",
	"steps/userMessage":            "acs.message.user",
	"steps/agentResponse":          "acs.message.agent",
	"steps/toolCallRequest":        "gen_ai.tool.call",
	"steps/toolCallResult":         "gen_ai.tool.result",
	"steps/knowledgeRetrieval":     "acs.knowledge.retrieval",
	"steps/memoryStore":            "acs.memory.store",
	"steps/memoryContextRetrieval": "acs.memory.retrieval",
	"steps/sessionEnd":             "acs.session.end",
	"steps/turnStart":              "acs.turn",
	"steps/turnEnd":                "acs.turn.end",
	"steps/preCompact":             "acs.compact",
	"steps/postCompact":            "acs.compact.complete",
	"steps/subagentStart":          "acs.subagent",
	"steps/subagentStop":           "acs.subagent.end",
	"steps/skillRegister":          "acs.skill.register",
	"steps/skillLoad":              "acs.skill.load",
	"steps/skillUnload":            "acs.skill.unload",
	"agbom/snapshot":               "acs.agbom",
	"agbom/changed":                "acs.agbom",
}

// OTelSpanName returns the normative OTel span name for an ACS step method.
func OTelSpanName(method string) (string, bool) {
	n, ok := otelSpanName[method]
	return n, ok
}

// OTelDecisionEventName is the span event every decision is recorded as, on
// the parent step span - never a separate span, so the verdict and the action
// it gates share an OTel context.
const OTelDecisionEventName = "acs.decision"

// OTelDecisionEvent renders a decision as the acs.decision span event's
// attributes: acs.decision always; each conditional attribute exactly when
// the response carries its source field (an empty array counts as absent);
// acs.policy.ids / acs.policy.versions / acs.policy.rule_ids as three
// parallel arrays sourced from policy_references itself, an empty string
// where an entry lacks the field, so a reader lines them up by position.
func OTelDecisionEvent(res *Result) map[string]any {
	attrs := map[string]any{"acs.decision": string(res.Decision)}
	if res.Reasoning != "" {
		attrs["acs.reasoning"] = res.Reasoning
	}
	if len(res.ReasonCodes) > 0 {
		attrs["acs.reason_codes"] = res.ReasonCodes
	}
	if len(res.PolicyReferences) > 0 {
		ids := make([]string, len(res.PolicyReferences))
		versions := make([]string, len(res.PolicyReferences))
		rules := make([]string, len(res.PolicyReferences))
		for i, pr := range res.PolicyReferences {
			ids[i] = pr.PolicyID
			rules[i] = pr.RuleID
		}
		attrs["acs.policy.ids"] = ids
		attrs["acs.policy.versions"] = versions
		attrs["acs.policy.rule_ids"] = rules
	}
	return attrs
}
