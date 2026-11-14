// Package acs implements the OWASP Agent Control Standard (ACS) wire contract as
// a Go Guardian: it decodes the ACS request envelope, routes each hook to a
// Decider, and returns an ACS disposition. It carries the wire and the mapping
// only, never policy, identity, or consent logic; a host supplies those by
// implementing Decider and verifying the envelope's identity. This keeps the
// package backend-neutral and dependency-light (standard library only), so any
// policy engine can sit behind it.
//
// Grounded in the published v0.1.0 schemas:
//
//	request-envelope.json, response-envelope.json,
//	hooks/tool-call-request.json, hooks/tool-call-result.json
//
// This package claims ACS-Core (the Instrument baseline) only. Trace, Inspect,
// Provenance, and the ACS-Crypto signature profiles are declared at handshake as
// they are built, not implied here.
package acs

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Version is the ACS specification version this guardian implements and echoes
// in every result's acs_version. Kept in step with the schema set under
// .../schema/v0.1.0/ .
const Version = "0.1.0"

// Reserved JSON-RPC method names this guardian handles. The full ACS method
// space is larger (steps/*, protocols/*, agbom/*, system/*, handshake/*); the
// initial slice evaluates the primary enforcement gate (toolCallRequest),
// observes toolCallResult, and answers liveness and handshake.
const (
	MethodToolCallRequest = "steps/toolCallRequest"
	MethodToolCallResult  = "steps/toolCallResult"
	MethodHandshakeHello  = "handshake/hello"
	MethodSystemPing      = "system/ping"
)

// Request is the ACS request envelope: a JSON-RPC 2.0 request whose params carry
// the ACS fields. Sent by the Observed Agent to the Guardian.
type Request struct {
	JSONRPC string          `json:"jsonrpc"` // const "2.0"
	Method  string          `json:"method"`
	ID      json.RawMessage `json:"id"` // string or number; echoed verbatim
	Params  Params          `json:"params"`
}

// Params is the AcsParams object inside a request envelope.
type Params struct {
	ACSVersion string          `json:"acs_version"`
	RequestID  string          `json:"request_id"` // uuid
	Timestamp  string          `json:"timestamp"`  // RFC 3339
	Nonce      string          `json:"nonce,omitempty"`
	TenantID   string          `json:"tenant_id,omitempty"`
	Metadata   Metadata        `json:"metadata"`
	Payload    json.RawMessage `json:"payload"`
	Signature  *Signature      `json:"signature,omitempty"`
}

// Metadata names the actor and the session. agent_id and session_id are the two
// required fields; the rest situate the step in its turn and environment.
type Metadata struct {
	AgentID      string `json:"agent_id"`
	AgentName    string `json:"agent_name,omitempty"`
	SessionID    string `json:"session_id"` // uuid
	TurnID       string `json:"turn_id,omitempty"`
	ParentTurnID string `json:"parent_turn_id,omitempty"`
}

// Signature is the envelope's cryptographic signature. HMAC-SHA256 is the v0.1
// baseline; asymmetric and PQC algorithms are the ACS-Crypto profile. The
// canonical signing input is the JCS canonicalization (RFC 8785) of the envelope
// with the signature field removed. Verification is wired by the guardian's
// identity layer (aauth), not here.
type Signature struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"` // base64
	KeyID     string `json:"key_id"`
}

// Tool identifies the tool a toolCall hook is about.
type Tool struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Provider string `json:"provider,omitempty"`
}

// Argument is one named tool argument. Provenance (ACS-Provenance) is omitted in
// the base slice.
type Argument struct {
	Value json.RawMessage `json:"value"`
}

// Intent is the optional natural-language framing of a tool call. It is never a
// decision input on its own; it is recorded, not trusted.
type Intent struct {
	Description string `json:"description,omitempty"`
	Goal        string `json:"goal,omitempty"`
}

// ToolCallRequest is the steps/toolCallRequest payload: the primary enforcement
// gate, fired before a tool runs. The capability discriminator
// (process.execute, network.egress, filesystem.delete, ...) is what the decision
// bridge keys on; raw_command carries a shell string when the tool accepts one.
type ToolCallRequest struct {
	Tool       Tool                `json:"tool"`
	Operation  string              `json:"operation,omitempty"`
	Capability string              `json:"capability,omitempty"`
	Arguments  map[string]Argument `json:"arguments"`
	RawCommand string              `json:"raw_command,omitempty"`
	Intent     *Intent             `json:"intent,omitempty"`
}

// ToolCallResult is the steps/toolCallResult payload: fired after a tool runs,
// before the result reaches the agent (an output-redaction gate). Observed in
// the initial slice, not yet gated.
type ToolCallResult struct {
	Tool         Tool         `json:"tool"`
	Operation    string       `json:"operation,omitempty"`
	RequestIDRef string       `json:"request_id_ref,omitempty"`
	ExitStatus   string       `json:"exit_status"` // success|failure|timeout|blocked
	Outputs      []OutputItem `json:"outputs"`
	DurationMS   int          `json:"duration_ms,omitempty"`
}

// OutputItem is one tool output value.
type OutputItem struct {
	Value json.RawMessage `json:"value"`
}

// Decision is an ACS disposition. All five are rendered on the wire: modify
// carries a Modifications object and defer carries DeferDetails, both required
// by the response schema; a Verdict claiming either without the object is
// answered with a fail-closed deny rather than an invalid result.
type Decision string

const (
	DecisionAllow  Decision = "allow"
	DecisionDeny   Decision = "deny"
	DecisionModify Decision = "modify"
	DecisionAsk    Decision = "ask"
	DecisionDefer  Decision = "defer"
)

// Response is the ACS response envelope: a JSON-RPC 2.0 response carrying either
// a Result (for hooks, system, agbom) or an Error. id echoes the request id, or
// is JSON null when it could not be determined.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  *Result         `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// Result is the AcsResult: the guardian's verdict on a hook. reasoning is
// required by the schema on any decision other than allow; modifications is
// required with decision "modify" and defer_details with decision "defer".
type Result struct {
	Type             string         `json:"type"` // const "final" in v0.1
	ACSVersion       string         `json:"acs_version"`
	RequestID        string         `json:"request_id"`
	Decision         Decision       `json:"decision"`
	Reasoning        string         `json:"reasoning,omitempty"`
	ReasonCodes      []string       `json:"reason_codes,omitempty"`
	PolicyReferences []PolicyRef    `json:"policy_references,omitempty"`
	Modifications    *Modifications `json:"modifications,omitempty"`
	DeferDetails     *DeferDetails  `json:"defer_details,omitempty"`
}

// Modifications is the modifications.json object carried by a modify decision.
// The schema allows exactly one of two shapes: modified_content alone (a
// wholesale payload replacement), or structured edits (redactions and/or
// parameter_overrides) without modified_content.
type Modifications struct {
	ModifiedContent    string                     `json:"modified_content,omitempty"`
	Redactions         []Redaction                `json:"redactions,omitempty"`
	ParameterOverrides map[string]json.RawMessage `json:"parameter_overrides,omitempty"`
}

// Redaction replaces the value at a JSON-pointer path in the hook payload.
// An empty Replacement means the schema default "[REDACTED]".
type Redaction struct {
	Path        string `json:"path"`
	Replacement string `json:"replacement,omitempty"`
}

// Validate checks the schema's oneOf: exactly the wholesale shape or the
// structured shape, never both and never neither, with every redaction naming
// a path. A modify verdict failing this is answered as a fail-closed deny.
func (m *Modifications) Validate() error {
	if m == nil {
		return errors.New("modify decision carries no modifications object")
	}
	wholesale := m.ModifiedContent != ""
	structured := len(m.Redactions) > 0 || len(m.ParameterOverrides) > 0
	switch {
	case wholesale && structured:
		return errors.New("modifications mixes modified_content with structured edits (schema oneOf)")
	case !wholesale && !structured:
		return errors.New("modifications is empty: neither modified_content nor structured edits")
	}
	for _, r := range m.Redactions {
		if r.Path == "" {
			return errors.New("redaction without a path")
		}
	}
	return nil
}

// DeferDetails is the defer-details.json object carried by a defer decision:
// why the guardian could not decide, how the deferral resolves, and what the
// verdict becomes if it never does (deny unless stated otherwise).
type DeferDetails struct {
	Reason              string   `json:"reason"`                     // insufficient_context|conflicting_policies|low_confidence|pending_dependency
	ResolutionMethod    string   `json:"resolution_method"`          // additional_context|human_approval|timeout
	ResolutionTimeoutMS int      `json:"resolution_timeout_ms"`      // minimum 0
	TimeoutDecision     Decision `json:"timeout_decision,omitempty"` // deny (default) or ask
	RequiredContext     []string `json:"required_context,omitempty"`
}

var (
	deferReasons = map[string]bool{"insufficient_context": true, "conflicting_policies": true,
		"low_confidence": true, "pending_dependency": true}
	deferMethods = map[string]bool{"additional_context": true, "human_approval": true, "timeout": true}
)

// Validate checks the schema's required fields and enums. A defer verdict
// failing this is answered as a fail-closed deny.
func (d *DeferDetails) Validate() error {
	if d == nil {
		return errors.New("defer decision carries no defer_details object")
	}
	if !deferReasons[d.Reason] {
		return fmt.Errorf("defer reason %q is not in the schema enum", d.Reason)
	}
	if !deferMethods[d.ResolutionMethod] {
		return fmt.Errorf("defer resolution_method %q is not in the schema enum", d.ResolutionMethod)
	}
	if d.ResolutionTimeoutMS < 0 {
		return errors.New("defer resolution_timeout_ms is negative")
	}
	if d.TimeoutDecision != "" && d.TimeoutDecision != DecisionDeny && d.TimeoutDecision != DecisionAsk {
		return fmt.Errorf("defer timeout_decision %q must be deny or ask", d.TimeoutDecision)
	}
	return nil
}

// PolicyRef names a policy or rule that fired.
type PolicyRef struct {
	PolicyID   string `json:"policy_id,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
	RuleID     string `json:"rule_id,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ServerHello is the handshake/hello result: capability negotiation. Provisional
// shape pending the published handshake.json; carries the negotiated version and
// the profiles this guardian claims. It deliberately has no decision field, which
// is how a response consumer tells it apart from an AcsResult.
type ServerHello struct {
	NegotiatedVersion string   `json:"negotiated_version"`
	ACSVersion        string   `json:"acs_version"`
	Profiles          []string `json:"profiles"`
	Identity          string   `json:"identity_scheme"`
	// AgBOMSerializations names the serializations this guardian can render
	// from a canonical AgBOM on request (inspect/format-mapping.json).
	AgBOMSerializations []string `json:"agbom_serializations_supported,omitempty"`
}

// ToolCall decodes the request's payload as a steps/toolCallRequest. It returns
// an error if the payload is absent or malformed; the guardian treats that as a
// fail-closed deny on the enforcement gate.
func (r *Request) ToolCall() (ToolCallRequest, error) {
	var tc ToolCallRequest
	err := json.Unmarshal(r.Params.Payload, &tc)
	return tc, err
}
