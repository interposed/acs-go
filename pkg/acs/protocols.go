package acs

// The protocol extensions: MCP (protocols/MCP/*) and A2A. Grounded in the
// published extension documents on the integration branch
// (docs/spec/instrument/extend_mcp.md, docs/spec/instrument/a2a/*): an MCP
// message is wrapped verbatim under the method "protocols/MCP/<mcp-method>",
// and an A2A message rides under the A2A method name itself with a payload
// plus an optional from/to agent-card context.
//
// One honesty note, recorded here the way the signature-encoding caveats are:
// those documents show request params that do NOT follow the normative
// request-envelope.json (no acs_version / request_id / signature), and a
// modify example carrying "modifiedRequest" where modifications.json defines
// the modify object. This implementation accepts the documented request
// wrapping and answers with the NORMATIVE result envelope (decision /
// reasoning / modifications), pending reconciliation upstream. A modified
// protocol message travels as modifications.modified_content (the serialized
// rewritten message), the schema's wholesale-replacement shape.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// MCPMethodPrefix prefixes every wrapped MCP method.
const MCPMethodPrefix = "protocols/MCP/"

// a2aMethods is the published A2A hook set; the ACS method name is the A2A
// protocol's own method field.
var a2aMethods = map[string]bool{
	"message/send":                     true,
	"message/stream":                   true,
	"tasks/cancel":                     true,
	"tasks/get":                        true,
	"tasks/resubscribe":                true,
	"tasks/pushNotificationConfig/set": true,
	"tasks/pushNotificationConfig/get": true,
}

// IsMCPMethod reports whether an envelope method is a wrapped MCP message.
func IsMCPMethod(m string) bool { return strings.HasPrefix(m, MCPMethodPrefix) }

// IsA2AMethod reports whether an envelope method is a published A2A hook.
func IsA2AMethod(m string) bool { return a2aMethods[m] }

// WrappedMessage is one JSON-RPC 2.0 message carried verbatim inside a
// protocol hook (the MCP message, or the A2A payload).
type WrappedMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// validateWrapped enforces the carried message's own JSON-RPC shape and that
// its method matches what the outer envelope claims to wrap: a mismatch means
// the label and the message disagree, and deciding on the label while
// forwarding the message would be a bypass.
func (w *WrappedMessage) validateWrapped(wantMethod string) error {
	if w.JSONRPC != "2.0" {
		return fmt.Errorf("wrapped message jsonrpc must be \"2.0\"")
	}
	if w.Method == "" {
		return fmt.Errorf("wrapped message requires method")
	}
	if wantMethod != "" && w.Method != wantMethod {
		return fmt.Errorf("outer method wraps %q but the carried message says %q", wantMethod, w.Method)
	}
	return nil
}

// MCPCall is a decoded protocols/MCP/* request: the MCP method being governed
// and the wrapped MCP message verbatim.
type MCPCall struct {
	Method  string // the MCP method (the part after protocols/MCP/)
	Message WrappedMessage
	Raw     json.RawMessage // the wrapped message's received bytes
}

// MCPToolCall is the params shape of an MCP tools/call, for deciders that
// gate at tool granularity.
type MCPToolCall struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ToolCall decodes a tools/call message's params. For any other MCP method it
// returns false.
func (c *MCPCall) ToolCall() (MCPToolCall, bool) {
	if c.Method != "tools/call" {
		return MCPToolCall{}, false
	}
	var tc MCPToolCall
	if err := json.Unmarshal(c.Message.Params, &tc); err != nil || tc.Name == "" {
		return MCPToolCall{}, false
	}
	return tc, true
}

// ParseMCPCall decodes a protocols/MCP/* request from the envelope method and
// its raw params. The documented wrapping carries the MCP message as the
// request params verbatim.
func ParseMCPCall(envMethod string, rawParams json.RawMessage) (*MCPCall, error) {
	method := strings.TrimPrefix(envMethod, MCPMethodPrefix)
	if method == "" {
		return nil, fmt.Errorf("acs: empty MCP method")
	}
	raw := rawParams
	if len(raw) == 0 {
		return nil, fmt.Errorf("acs: protocols/MCP requires the wrapped MCP message")
	}
	var w WrappedMessage
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil, err
	}
	if err := w.validateWrapped(method); err != nil {
		return nil, fmt.Errorf("acs: %w", err)
	}
	return &MCPCall{Method: method, Message: w, Raw: raw}, nil
}

// A2AAgentCard identifies one party of an A2A exchange; URL is the policy
// hook point (where the message is going, or came from).
type A2AAgentCard struct {
	Name     string          `json:"name,omitempty"`
	URL      string          `json:"url,omitempty"`
	Version  string          `json:"version,omitempty"`
	Provider json.RawMessage `json:"provider,omitempty"`
	Identity json.RawMessage `json:"identity,omitempty"`
}

// A2AParty wraps a card with its role (client|server).
type A2AParty struct {
	Agent A2AAgentCard `json:"agent"`
	Role  string       `json:"role,omitempty"`
}

// A2AContext names the exchange's two parties.
type A2AContext struct {
	From *A2AParty `json:"from,omitempty"`
	To   *A2AParty `json:"to,omitempty"`
}

// A2ACall is a decoded A2A hook: the A2A message verbatim plus the optional
// reasoning and party context the wrapping carries.
type A2ACall struct {
	Method    string
	Payload   WrappedMessage
	Raw       json.RawMessage
	Reasoning string
	Context   *A2AContext
}

// CounterpartURL is the CLAIMED network counterpart: the to-card's URL, and
// only that. There is deliberately no fallback to the from-card: the sender
// authors both cards, and substituting its own (likely allowlisted) card for
// a missing counterpart would answer "may you talk to X" with a decision
// about "you" (audit finding run-5 core/guardian:DecideA2A:counterpart-url-
// sender-chosen-with-to-from-fallback). Empty means the context names no
// counterpart, which a fail-closed decider holds rather than guesses. The
// value is a claim either way - the cards are unauthenticated and nothing
// binds the claimed URL to where the message is actually delivered - so a
// decider gates the claim and says so, never pretending kernel-grade truth.
func (c *A2ACall) CounterpartURL() string {
	if c.Context == nil || c.Context.To == nil {
		return ""
	}
	return c.Context.To.Agent.URL
}

// ParseA2ACall decodes an A2A hook from the envelope method and its raw
// params, which carry {payload, reasoning, context} per the published
// wrapping.
func ParseA2ACall(envMethod string, rawParams json.RawMessage) (*A2ACall, error) {
	raw := rawParams
	if len(raw) == 0 {
		return nil, fmt.Errorf("acs: A2A hook requires params")
	}
	var wire struct {
		Payload   json.RawMessage `json:"payload"`
		Reasoning string          `json:"reasoning,omitempty"`
		Context   *A2AContext     `json:"context,omitempty"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}
	if len(wire.Payload) == 0 {
		return nil, fmt.Errorf("acs: A2A hook requires payload (the wrapped A2A message)")
	}
	var w WrappedMessage
	if err := json.Unmarshal(wire.Payload, &w); err != nil {
		return nil, err
	}
	if err := w.validateWrapped(envMethod); err != nil {
		return nil, fmt.Errorf("acs: %w", err)
	}
	return &A2ACall{Method: envMethod, Payload: w, Raw: wire.Payload, Reasoning: wire.Reasoning, Context: wire.Context}, nil
}

// ProtocolDecider is the optional extension a Decider implements to govern
// the protocol surfaces. Both are enforcement gates, not telemetry: a
// guardian without this interface answers them with a fail-closed deny, never
// a silent allow - the extension documents require the observed agent to
// enforce the verdict before forwarding.
type ProtocolDecider interface {
	DecideMCP(ctx context.Context, env *Request, call *MCPCall) (Verdict, error)
	DecideA2A(ctx context.Context, env *Request, call *A2ACall) (Verdict, error)
}

// handleMCP serves protocols/MCP/*.
func (g *Guardian) handleMCP(w http.ResponseWriter, ctx context.Context, req *Request, rawParams json.RawMessage) {
	if g.RequireProvenance {
		// The documented protocol wrappings carry the raw MCP message and
		// have no place for per-member provenance labels, so a deployment
		// claiming the ACS-Provenance profile cannot admit them: the same
		// unlabeled data a labeled hook would deny must not reach a verdict by
		// changing envelopes (audit finding run-5 acs-go/guardian:handleMCP:
		// require-provenance-not-applied-on-protocol-routes).
		g.respond(w, req, denyResult(req.Params.RequestID,
			"ACS-Provenance profile: protocol wrappings carry no provenance labels; fail-closed deny", []string{"acs_provenance_missing"}))
		return
	}
	call, err := ParseMCPCall(req.Method, rawParams)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"malformed MCP wrapping; fail-closed deny: "+err.Error(), []string{"acs_payload_invalid"}))
		return
	}
	pd, ok := g.Decider.(ProtocolDecider)
	if !ok {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"this guardian wires no protocol decider; MCP traffic is denied fail-closed", []string{"protocol_ungoverned"}))
		return
	}
	v, err := pd.DecideMCP(ctx, req, call)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"guardian could not reach a verdict; fail-closed deny", []string{"guardian_decide_error"}))
		return
	}
	g.respond(w, req, verdictResult(req.Params.RequestID, v))
}

// handleA2A serves the A2A hooks.
func (g *Guardian) handleA2A(w http.ResponseWriter, ctx context.Context, req *Request, rawParams json.RawMessage) {
	if g.RequireProvenance {
		// The documented protocol wrappings carry the raw A2A message and
		// have no place for per-member provenance labels, so a deployment
		// claiming the ACS-Provenance profile cannot admit them: the same
		// unlabeled data a labeled hook would deny must not reach a verdict by
		// changing envelopes (audit finding run-5 acs-go/guardian:handleMCP:
		// require-provenance-not-applied-on-protocol-routes).
		g.respond(w, req, denyResult(req.Params.RequestID,
			"ACS-Provenance profile: protocol wrappings carry no provenance labels; fail-closed deny", []string{"acs_provenance_missing"}))
		return
	}
	call, err := ParseA2ACall(req.Method, rawParams)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"malformed A2A wrapping; fail-closed deny: "+err.Error(), []string{"acs_payload_invalid"}))
		return
	}
	pd, ok := g.Decider.(ProtocolDecider)
	if !ok {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"this guardian wires no protocol decider; A2A traffic is denied fail-closed", []string{"protocol_ungoverned"}))
		return
	}
	v, err := pd.DecideA2A(ctx, req, call)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"guardian could not reach a verdict; fail-closed deny", []string{"guardian_decide_error"}))
		return
	}
	g.respond(w, req, verdictResult(req.Params.RequestID, v))
}
