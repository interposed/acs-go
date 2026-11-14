package acs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
)

// maxEnvelopeBytes caps one request envelope. Tool arguments ride in it, so it
// is generous, but it is a bound: an unbounded read is a trivial resource DoS.
const maxEnvelopeBytes = 1 << 20

// Verdict is a Decider's answer: the ACS disposition plus its explanation. The
// schema requires a reasoning string on any decision other than allow, so a
// Decider that denies, asks, or defers must say why.
type Verdict struct {
	Decision    Decision
	Reasoning   string
	ReasonCodes []string
	PolicyRefs  []PolicyRef
	// Modifications is required when Decision is modify; DeferDetails when it
	// is defer. A verdict claiming either decision without a valid object is
	// answered as a fail-closed deny, never an invalid result on the wire.
	Modifications *Modifications
	DeferDetails  *DeferDetails
}

// Decider renders a verdict for a decoded hook. It is the seam between the ACS
// wire and whatever decides: a host implements it over its own policy engine,
// identity verification, and consent mechanism, and this package never needs to
// know which. A test supplies a fake.
//
// Returning an error means the backend could not reach a verdict. The guardian
// treats that as a fail-closed deny on the enforcement gate, the opposite of the
// reference implementation's fail-open default.
type Decider interface {
	// DecideToolCall renders the verdict for one steps/toolCallRequest. env is
	// the full request envelope (metadata, signature, timestamps) so the backend
	// can verify identity; tc is the already-decoded payload.
	DecideToolCall(ctx context.Context, env *Request, tc ToolCallRequest) (Verdict, error)
}

// HookDecider is the optional extension a Decider implements to receive the
// rest of the Instrument hook catalog (toolCallResult, agentTrigger,
// userMessage, agentResponse, the memory and knowledge hooks). The payload has
// already been decoded and schema-validated when this is called; the backend
// re-decodes it with env.Hook() or the typed accessors. A backend that does not
// implement this still gets an honest wire: the guardian answers those hooks
// with an explicit "observed, not gated" allow, never a method-not-found.
//
// Returning an error means no verdict could be reached and is answered with a
// fail-closed deny, exactly as on the tool-call gate.
type HookDecider interface {
	DecideHook(ctx context.Context, env *Request) (Verdict, error)
}

// Guardian serves the ACS wire over HTTP (JSON-RPC 2.0). It is fail-closed on the
// enforcement gate (steps/toolCallRequest) and honest about the rest: a method it
// does not implement returns a JSON-RPC "method not found" rather than a silent
// allow, so a fail-closed host shim denies on it.
type Guardian struct {
	Decider        Decider
	Profiles       []string // conformance profiles claimed at handshake
	IdentityScheme string   // identity scheme advertised at handshake

	// HMACKeys are the shared secrets for envelope signature verification
	// (ACS-Core HMAC-SHA256 baseline), keyed by the signature's key_id. When
	// set, a present signature is always verified and an invalid one is
	// refused even if RequireSignature is false: a bad signature is worse
	// than none.
	HMACKeys HMACKeys
	// PublicKeys are the asymmetric verification keys (ACS-Crypto classical:
	// ECDSA-P256, RSA-PSS-SHA256), keyed by the signature's key_id. The same
	// present-is-verified rule applies.
	PublicKeys VerificationKeys
	// RequireSignature refuses any envelope without a valid signature. With
	// no keys configured this refuses everything, which is the correct
	// fail-closed reading of that misconfiguration.
	RequireSignature bool
	// RequireProvenance enforces the ACS-Provenance strict payload variants
	// (hooks/*.acs-provenance.json): on the seven content hooks, every
	// data-bearing member must carry its own valid provenance or the step is
	// denied fail-closed. Off, the base schemas apply (ACS-Core).
	RequireProvenance bool
	// OnRefused, when non-nil, is called for every envelope the wire layer
	// refuses BEFORE dispatch (a failed signature, an oversized body, a parse
	// error): the class of traffic most interesting to an investigator would
	// otherwise leave no record anywhere (audit finding run-5 acs-go:
	// ServeHTTP:signature-rejected-gate-deny-bypasses-trace-and-audit). env
	// may be partially decoded or nil for unparseable bodies; reason names
	// the refusal. The callback must not block.
	OnRefused func(env *Request, reason string)
	// Trace, when non-nil, receives the ACS-Trace OCSF stream: for every
	// decided step, one step event in its normative class (OCSFStepRecord)
	// and one decision event (OCSFDecisionRecord), each as one JSON line.
	// A write failure never fails the decision: losing telemetry must not
	// change a verdict.
	Trace io.Writer

	traceMu sync.Mutex
}

// New builds a Guardian that claims ACS-Core and advertises aauth as its identity
// scheme. Add profiles (Trace, Inspect, ...) as they are built.
func New(d Decider) *Guardian {
	return &Guardian{Decider: d, Profiles: []string{"ACS-Core"}, IdentityScheme: "aauth"}
}

// JSON-RPC 2.0 error codes used here.
const (
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
)

// ctxKey keys values this package stores on the request context.
type ctxKey int

const credentialKey ctxKey = iota

// Credential returns the transport credential the guardian received with the
// request (the HTTP Authorization header value, e.g. "Bearer <token>"), or ""
// when none was presented. A Decider uses it to verify the caller's identity
// under whatever scheme the deployment declared at handshake; this package never
// interprets it.
func Credential(ctx context.Context) string {
	v, _ := ctx.Value(credentialKey).(string)
	return v
}

// WithCredential returns a context carrying a transport credential, as ServeHTTP
// does for the Authorization header. Exported so tests and non-HTTP transports
// can supply one.
func WithCredential(ctx context.Context, cred string) context.Context {
	return context.WithValue(ctx, credentialKey, cred)
}

var nullID = json.RawMessage("null")

// ServeHTTP handles one ACS request. Mount it at the guardian path (the reference
// uses /acs). Only POST is accepted.
func (g *Guardian) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		if g.OnRefused != nil {
			g.OnRefused(nil, "non-POST request refused")
		}
		writeError(w, nullID, codeInvalidRequest, "ACS guardian accepts POST only")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxEnvelopeBytes+1))
	if err != nil {
		// Recorded like every other pre-dispatch refusal: these arms carry no
		// envelope content, but a record-free arm is still a record-free
		// liveness/fingerprinting channel (run-7 finding acs-go:ServeHTTP:
		// body-read-error-refusal-skips-onrefused).
		if g.OnRefused != nil {
			g.OnRefused(nil, "body read error")
		}
		writeError(w, nullID, codeParseError, "read error: "+err.Error())
		return
	}
	if len(raw) > maxEnvelopeBytes {
		if g.OnRefused != nil {
			g.OnRefused(nil, "envelope exceeds size limit")
		}
		writeError(w, nullID, codeInvalidRequest, "envelope exceeds size limit")
		return
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		if g.OnRefused != nil {
			g.OnRefused(nil, "parse error")
		}
		writeError(w, nullID, codeParseError, "parse error: "+err.Error())
		return
	}
	if req.JSONRPC != "2.0" {
		if g.OnRefused != nil {
			// Every pre-dispatch wire refusal is recorded; the version check
			// was the one gap in that contract (run-6 finding acs-go:
			// ServeHTTP:jsonrpc-version-refusal-skips-onrefused).
			g.OnRefused(&req, "jsonrpc version refused")
		}
		writeError(w, req.ID, codeInvalidRequest, "jsonrpc must be \"2.0\"")
		return
	}

	// Envelope authentication (ACS-Core baseline). Verified against the raw
	// bytes as received, never a re-marshaled struct.
	if g.HMACKeys != nil || g.PublicKeys != nil || g.RequireSignature {
		verr := VerifyEnvelope(raw, g.HMACKeys, g.PublicKeys)
		switch {
		case verr == nil:
			// verified
		case errors.Is(verr, ErrNoSignature) && !g.RequireSignature:
			// unauthenticated envelope admitted; identity stays unverified
		default:
			if g.OnRefused != nil {
				g.OnRefused(&req, "envelope signature rejected: "+verr.Error())
			}
			if req.Method == MethodToolCallRequest {
				// Through respond(), so the fail-closed deny reaches the
				// trace stream like every other decided gate request.
				g.respond(w, &req, denyResult(req.Params.RequestID,
					"envelope signature rejected (fail-closed): "+verr.Error(), []string{"signature_invalid"}))
			} else {
				writeError(w, req.ID, codeInvalidRequest, "envelope signature rejected: "+verr.Error())
			}
			return
		}
	}

	ctx := WithCredential(r.Context(), r.Header.Get("Authorization"))

	switch req.Method {
	case MethodToolCallRequest:
		g.handleToolCall(w, ctx, &req)
	case MethodToolCallResult, MethodAgentTrigger, MethodUserMessage, MethodAgentResponse,
		MethodMemoryContextRetrieval, MethodKnowledgeRetrieval, MethodMemoryStore,
		MethodSessionStart, MethodSessionEnd, MethodTurnStart, MethodTurnEnd,
		MethodPreCompact, MethodPostCompact, MethodSubagentStart, MethodSubagentStop,
		MethodSkillRegister, MethodSkillLoad, MethodSkillUnload:
		g.handleHook(w, ctx, &req)
	case MethodAgBOMSnapshot:
		g.handleAgBOMSnapshot(w, ctx, &req)
	case MethodAgBOMChanged:
		g.handleAgBOMChanged(w, ctx, &req)
	case MethodSystemPing:
		writeResult(w, req.ID, allowResult(req.Params.RequestID, "pong"))
	case MethodHandshakeHello:
		writeHello(w, req.ID, &ServerHello{
			NegotiatedVersion:   Version,
			ACSVersion:          Version,
			Profiles:            g.Profiles,
			Identity:            g.IdentityScheme,
			AgBOMSerializations: AgBOMSerializations, // this package renders all three
		})
	default:
		if IsMCPMethod(req.Method) {
			g.handleMCP(w, ctx, &req, paramsRaw(raw))
			return
		}
		if IsA2AMethod(req.Method) {
			g.handleA2A(w, ctx, &req, paramsRaw(raw))
			return
		}
		// Honest about coverage: a hook we do not evaluate is not silently
		// allowed. The host shim is fail-closed, so it denies on this. The
		// refusal is recorded like every other pre-dispatch refusal, so
		// method-probing is visible to the audit plane.
		if g.OnRefused != nil {
			g.OnRefused(&req, "method not implemented: "+req.Method)
		}
		writeError(w, req.ID, codeMethodNotFound, "method not implemented by this guardian: "+req.Method)
	}
}

// handleToolCall is the enforcement gate. Any failure to reach a verdict is a
// fail-closed deny.
func (g *Guardian) handleToolCall(w http.ResponseWriter, ctx context.Context, req *Request) {
	tc, err := req.ToolCall()
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"malformed toolCallRequest payload; fail-closed deny", []string{"acs_payload_invalid"}))
		return
	}
	if g.RequireProvenance {
		if err := validateProvenanceProfile(req.Method, req.Params.Payload); err != nil {
			g.respond(w, req, denyResult(req.Params.RequestID,
				"ACS-Provenance profile: unlabeled data; fail-closed deny: "+err.Error(), []string{"acs_provenance_missing"}))
			return
		}
	}
	if g.Decider == nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"guardian has no decider configured; fail-closed deny", []string{"guardian_misconfigured"}))
		return
	}
	v, err := g.Decider.DecideToolCall(ctx, req, tc)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"guardian could not reach a verdict; fail-closed deny", []string{"guardian_decide_error"}))
		return
	}
	g.respond(w, req, verdictResult(req.Params.RequestID, v))
}

// verdictResult renders a Decider's verdict as a schema-valid AcsResult. The
// schema requires reasoning on any non-allow decision, modifications on
// modify, and defer_details on defer; a verdict that cannot be rendered
// validly becomes a fail-closed deny that says why.
func verdictResult(reqID string, v Verdict) *Result {
	switch v.Decision {
	case DecisionModify:
		if err := v.Modifications.Validate(); err != nil {
			return denyResult(reqID, "modify verdict rejected ("+err.Error()+"); fail-closed deny",
				[]string{"acs_result_invalid"})
		}
	case DecisionDefer:
		if err := v.DeferDetails.Validate(); err != nil {
			return denyResult(reqID, "defer verdict rejected ("+err.Error()+"); fail-closed deny",
				[]string{"acs_result_invalid"})
		}
	}
	res := &Result{
		Type:             "final",
		ACSVersion:       Version,
		RequestID:        reqID,
		Decision:         v.Decision,
		Reasoning:        v.Reasoning,
		ReasonCodes:      v.ReasonCodes,
		PolicyReferences: v.PolicyRefs,
	}
	if v.Decision == DecisionModify {
		res.Modifications = v.Modifications
	}
	if v.Decision == DecisionDefer {
		res.DeferDetails = v.DeferDetails
	}
	if res.Decision != DecisionAllow && res.Reasoning == "" {
		res.Reasoning = "denied by policy"
	}
	return res
}

// handleHook routes one observational hook. The payload is schema-validated
// first (malformed is a fail-closed deny, never a silent pass), then the
// verdict comes from the backend's HookDecider when it has one, and otherwise
// is an explicit observed-not-gated allow: honest coverage either way.
func (g *Guardian) handleHook(w http.ResponseWriter, ctx context.Context, req *Request) {
	if _, err := req.Hook(); err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"malformed "+req.Method+" payload; fail-closed deny", []string{"acs_payload_invalid"}))
		return
	}
	if g.RequireProvenance {
		if err := validateProvenanceProfile(req.Method, req.Params.Payload); err != nil {
			g.respond(w, req, denyResult(req.Params.RequestID,
				"ACS-Provenance profile: unlabeled data; fail-closed deny: "+err.Error(), []string{"acs_provenance_missing"}))
			return
		}
	}
	hd, ok := g.Decider.(HookDecider)
	if !ok {
		g.respond(w, req, allowResult(req.Params.RequestID, req.Method+" observed; this guardian does not gate it"))
		return
	}
	v, err := hd.DecideHook(ctx, req)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"guardian could not reach a verdict; fail-closed deny", []string{"guardian_decide_error"}))
		return
	}
	g.respond(w, req, verdictResult(req.Params.RequestID, v))
}

// handleAgBOMSnapshot serves agbom/snapshot: full schema validation (document,
// every component, the agbom_hash when present) is fail-closed; the verdict
// then comes from the backend's InventoryDecider when it has one - a Guardian
// MAY deny a session whose component graph is banned - and is otherwise an
// explicit observed-not-gated allow.
func (g *Guardian) handleAgBOMSnapshot(w http.ResponseWriter, ctx context.Context, req *Request) {
	s, err := req.AgBOMSnapshot()
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"malformed agbom/snapshot payload; fail-closed deny: "+err.Error(), []string{"acs_payload_invalid"}))
		return
	}
	id, ok := g.Decider.(InventoryDecider)
	if !ok {
		g.respond(w, req, allowResult(req.Params.RequestID,
			fmt.Sprintf("agbom/snapshot recorded (%d components); this guardian does not gate the component graph", len(s.AgBOM.Components))))
		return
	}
	v, err := id.DecideAgBOMSnapshot(ctx, req, s)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"guardian could not reach a verdict; fail-closed deny", []string{"guardian_decide_error"}))
		return
	}
	g.respond(w, req, verdictResult(req.Params.RequestID, v))
}

// handleAgBOMChanged serves agbom/changed, the mid-session mutation: same
// fail-closed validation, same optional InventoryDecider (a Guardian MAY deny
// a hot-swap), same explicit observed allow without one.
func (g *Guardian) handleAgBOMChanged(w http.ResponseWriter, ctx context.Context, req *Request) {
	ch, err := req.AgBOMChanged()
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"malformed agbom/changed payload; fail-closed deny: "+err.Error(), []string{"acs_payload_invalid"}))
		return
	}
	id, ok := g.Decider.(InventoryDecider)
	if !ok {
		g.respond(w, req, allowResult(req.Params.RequestID,
			"agbom/changed recorded; this guardian does not gate the component graph"))
		return
	}
	v, err := id.DecideAgBOMChanged(ctx, req, ch)
	if err != nil {
		g.respond(w, req, denyResult(req.Params.RequestID,
			"guardian could not reach a verdict; fail-closed deny", []string{"guardian_decide_error"}))
		return
	}
	g.respond(w, req, verdictResult(req.Params.RequestID, v))
}

// respond emits the ACS-Trace events for a decided step and writes the result.
// The STEP record is emitted only for methods the normative step_to_class
// table maps (inventing a class for a protocol method would break the very
// conformance the stream claims); the DECISION record is disposition-keyed,
// not method-keyed, so it is emitted for every decided envelope - otherwise
// the sender's choice of wrapping would decide whether its denies reach the
// trace-fed SIEM (audit finding run-5 acs-go:respond:protocol-method-
// decisions-absent-from-acs-trace-stream). The writes are serialized so
// concurrent requests cannot interleave half-lines on a shared writer.
func (g *Guardian) respond(w http.ResponseWriter, env *Request, res *Result) {
	if g.Trace != nil {
		g.traceMu.Lock()
		if rec, ok := OCSFStepRecord(env); ok {
			if b, err := json.Marshal(rec); err == nil {
				_, _ = g.Trace.Write(append(b, '\n'))
			}
		}
		if b, err := json.Marshal(OCSFDecisionRecord(env, res)); err == nil {
			_, _ = g.Trace.Write(append(b, '\n'))
		}
		g.traceMu.Unlock()
	}
	writeResult(w, env.ID, res)
}

// paramsRaw re-extracts the request's params bytes from the received
// envelope: the protocol wrappings carry fields the typed Params drops.
func paramsRaw(raw []byte) json.RawMessage {
	var shell struct {
		Params json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(raw, &shell)
	return shell.Params
}

func allowResult(reqID, reason string) *Result {
	return &Result{Type: "final", ACSVersion: Version, RequestID: reqID, Decision: DecisionAllow, Reasoning: reason}
}

func denyResult(reqID, reason string, codes []string) *Result {
	return &Result{Type: "final", ACSVersion: Version, RequestID: reqID, Decision: DecisionDeny, Reasoning: reason, ReasonCodes: codes}
}

func writeResult(w http.ResponseWriter, id json.RawMessage, res *Result) {
	writeJSON(w, &Response{JSONRPC: "2.0", ID: idOrNull(id), Result: res})
}

func writeHello(w http.ResponseWriter, id json.RawMessage, hello *ServerHello) {
	// ServerHello rides the same result union; encode it via a thin envelope so
	// the decision-less branch is emitted.
	body, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  *ServerHello    `json:"result"`
	}{JSONRPC: "2.0", ID: idOrNull(id), Result: hello})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func writeError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeJSON(w, &Response{JSONRPC: "2.0", ID: idOrNull(id), Error: &RPCError{Code: code, Message: msg}})
}

func writeJSON(w http.ResponseWriter, resp *Response) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func idOrNull(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return nullID
	}
	return id
}
