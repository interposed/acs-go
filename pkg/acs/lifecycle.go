package acs

// The lifecycle slice of the Instrument hook catalog: session, turn,
// compaction, subagent, and skill hooks, grounded in the published payload
// schemas on the integration branch (hooks/session-start.json ...
// hooks/skill-unload.json). All are decidable through the HookDecider seam -
// the spec lets a Guardian deny a subagent spawn, a skill load outside its
// containment set, or a compaction - and are otherwise answered with the
// explicit observed-not-gated allow the rest of the catalog uses. Malformed
// payloads are fail-closed denies, never silent allows.

import (
	"encoding/json"
	"fmt"
)

// Lifecycle hook methods.
const (
	MethodSessionStart  = "steps/sessionStart"
	MethodSessionEnd    = "steps/sessionEnd"
	MethodTurnStart     = "steps/turnStart"
	MethodTurnEnd       = "steps/turnEnd"
	MethodPreCompact    = "steps/preCompact"
	MethodPostCompact   = "steps/postCompact"
	MethodSubagentStart = "steps/subagentStart"
	MethodSubagentStop  = "steps/subagentStop"
	MethodSkillRegister = "steps/skillRegister"
	MethodSkillLoad     = "steps/skillLoad"
	MethodSkillUnload   = "steps/skillUnload"
)

// UserIdentity is the platform-defined authenticated principal on a session
// start; the schema shows typical fields and leaves the shape open.
type UserIdentity struct {
	UserID               string          `json:"user_id,omitempty"`
	Roles                []string        `json:"roles,omitempty"`
	AuthenticationMethod string          `json:"authentication_method,omitempty"`
	Extra                json.RawMessage `json:"-"`
}

// SessionStartPayload is steps/sessionStart. When intent is present, the
// Guardian MUST treat it as the canonical session Intent: a later agentTrigger
// establishing a different one is to be rejected.
type SessionStartPayload struct {
	UserIdentity    *UserIdentity   `json:"user_identity,omitempty"`
	PolicyMode      string          `json:"policy_mode,omitempty"` // strict|moderate|permissive
	Intent          *TriggerIntent  `json:"intent,omitempty"`
	PlatformContext json.RawMessage `json:"platform_context,omitempty"`
}

// SessionEndPayload is steps/sessionEnd.
type SessionEndPayload struct {
	Reason         string          `json:"reason"` // completed|cancelled|error|timeout|abandoned
	Summary        json.RawMessage `json:"summary,omitempty"`
	FinalChainHash string          `json:"final_chain_hash,omitempty"`
}

// TurnStartPayload is steps/turnStart.
type TurnStartPayload struct {
	TurnID         string   `json:"turn_id"`
	TriggeredBy    string   `json:"triggered_by"` // user_message|auto_continuation|agent_loop|subagent_return|scheduled|external_event
	ParentTurnID   string   `json:"parent_turn_id,omitempty"`
	ExpectedInputs []string `json:"expected_inputs,omitempty"`
}

// ProvenancedSummary is the summary object turn-end, subagent-stop, and
// post-compact share: text plus the provenance the framework computed
// deterministically (the LLM must never be given the opportunity to forge it).
type ProvenancedSummary struct {
	Value      string      `json:"value"`
	Provenance *Provenance `json:"provenance"`
}

// Validate enforces the object's own required pair.
func (s *ProvenancedSummary) Validate() error {
	if s.Value == "" {
		return fmt.Errorf("summary requires value")
	}
	if s.Provenance == nil {
		return fmt.Errorf("summary requires provenance")
	}
	return s.Provenance.Validate()
}

// TurnEndPayload is steps/turnEnd.
type TurnEndPayload struct {
	TurnID        string              `json:"turn_id"`
	Outcome       string              `json:"outcome"` // completed|deferred|error|interrupted|denied_at_start
	StepCount     int                 `json:"step_count,omitempty"`
	Summary       *ProvenancedSummary `json:"summary,omitempty"`
	ToolCallCount int                 `json:"tool_call_count,omitempty"`
}

// PreCompactPayload is steps/preCompact: the step_ids about to be folded into
// a summary, so the Guardian sees exactly what the post-compaction lineage
// will reference.
type PreCompactPayload struct {
	EntriesToCompact            []string        `json:"entries_to_compact"`
	PreCompactProvenanceSummary json.RawMessage `json:"pre_compact_provenance_summary,omitempty"`
	TriggeredBy                 string          `json:"triggered_by"` // size_threshold|manual|agent_initiated|framework_initiated
	EstimatedInputTokens        int             `json:"estimated_input_tokens,omitempty"`
	TargetSummaryTokens         int             `json:"target_summary_tokens,omitempty"`
}

// PostCompactPayload is steps/postCompact: the summary that replaced the
// compacted entries, with its deterministic provenance and the chain hashes
// on either side of the fold.
type PostCompactPayload struct {
	Summary              ProvenancedSummary `json:"summary"`
	EntriesCompacted     []string           `json:"entries_compacted"`
	PreCompactChainHash  string             `json:"pre_compact_chain_hash"`
	PostCompactChainHash string             `json:"post_compact_chain_hash"`
	LineageDepthAfter    int                `json:"lineage_depth_after,omitempty"`
}

// SubagentDescriptor optionally names the spawned subagent.
type SubagentDescriptor struct {
	AgentID   string `json:"agent_id,omitempty"`
	AgentName string `json:"agent_name,omitempty"`
	ModelID   string `json:"model_id,omitempty"`
}

// SubagentStartPayload is steps/subagentStart. The Guardian MAY deny the
// spawn, for example when an inherit_subset intent grants capabilities
// outside the parent's.
type SubagentStartPayload struct {
	SubagentSessionID string              `json:"subagent_session_id"`
	ParentSessionID   string              `json:"parent_session_id"`
	ParentStepID      string              `json:"parent_step_id"`
	IntentDerivation  string              `json:"intent_derivation"` // inherit_full|inherit_subset|derived_from_parent|fresh
	SubagentIntent    *TriggerIntent      `json:"subagent_intent,omitempty"`
	Descriptor        *SubagentDescriptor `json:"subagent_descriptor,omitempty"`
}

// SubagentStopPayload is steps/subagentStop.
type SubagentStopPayload struct {
	SubagentSessionID string              `json:"subagent_session_id"`
	Outcome           string              `json:"outcome"` // completed|failed|cancelled|timeout|denied_at_spawn
	FinalChainHash    string              `json:"final_chain_hash,omitempty"`
	Summary           *ProvenancedSummary `json:"summary,omitempty"`
	SubagentStepCount int                 `json:"subagent_step_count,omitempty"`
}

// SkillDescriptor names a skill's source and publisher.
type SkillDescriptor struct {
	Name     string `json:"name,omitempty"`
	Version  string `json:"version,omitempty"`
	Provider string `json:"provider,omitempty"`
}

// SkillRegisterDefinition is the registered artifact: the digest commits to
// the COMPLETE loadable artifact (bundled model weights included), and body is
// the transient human-readable portion for inline inspection - present for
// the Guardian to analyze, never persisted downstream.
type SkillRegisterDefinition struct {
	Ref    string `json:"ref,omitempty"`
	Digest Digest `json:"digest"`
	Body   string `json:"body,omitempty"`
}

// SkillComposition is what the skill composes, by AgBOM component id;
// composed_skills is the containment set steps/skillLoad enforces.
type SkillComposition struct {
	Tools          []string `json:"tools,omitempty"`
	MCPServers     []string `json:"mcp_servers,omitempty"`
	A2APeers       []string `json:"a2a_peers,omitempty"`
	Models         []string `json:"models,omitempty"`
	ComposedSkills []string `json:"composed_skills,omitempty"`
}

// SkillRegisterPayload is steps/skillRegister: a skill admitted to the
// component set, its digest binding later loads to the vetted bytes.
type SkillRegisterPayload struct {
	SkillID                string                  `json:"skill_id"`
	Skill                  *SkillDescriptor        `json:"skill,omitempty"`
	Definition             SkillRegisterDefinition `json:"definition"`
	DeclaredCapabilities   []string                `json:"declared_capabilities"`
	Composition            *SkillComposition       `json:"composition,omitempty"`
	RegistrationProvenance *Provenance             `json:"registration_provenance,omitempty"`
}

// SkillLoadPathEntry is one link in the load cascade, root first.
type SkillLoadPathEntry struct {
	SkillID string `json:"skill_id"`
}

// SkillLoadPayload is steps/skillLoad. The digest is of the artifact actually
// loading; a mismatch against the registered digest means the artifact changed
// between registration and load. load_path is the cascade (A loads B loads C),
// the surface depth limits and containment policy apply to.
type SkillLoadPayload struct {
	SkillID              string               `json:"skill_id"`
	Digest               Digest               `json:"digest"`
	RegistrationRef      string               `json:"registration_ref,omitempty"`
	LoadTrigger          string               `json:"load_trigger"` // user|agent_decision|skill_composition|system
	LoadPath             []SkillLoadPathEntry `json:"load_path"`
	ParentStepID         string               `json:"parent_step_id,omitempty"`
	DigestVerified       *bool                `json:"digest_verified,omitempty"`
	DeclaredCapabilities []string             `json:"declared_capabilities,omitempty"`
}

// SkillUnloadPayload is steps/skillUnload.
type SkillUnloadPayload struct {
	SkillID    string `json:"skill_id"`
	Reason     string `json:"reason"` // session_end|explicit_unload|replaced|error
	ReplacedBy string `json:"replaced_by,omitempty"`
}

// Enum tables, verbatim from the schemas.
var (
	sessionEndReasons  = map[string]bool{"completed": true, "cancelled": true, "error": true, "timeout": true, "abandoned": true}
	policyModes        = map[string]bool{"strict": true, "moderate": true, "permissive": true}
	turnTriggers       = map[string]bool{"user_message": true, "auto_continuation": true, "agent_loop": true, "subagent_return": true, "scheduled": true, "external_event": true}
	turnOutcomes       = map[string]bool{"completed": true, "deferred": true, "error": true, "interrupted": true, "denied_at_start": true}
	compactTriggers    = map[string]bool{"size_threshold": true, "manual": true, "agent_initiated": true, "framework_initiated": true}
	intentDerivations  = map[string]bool{"inherit_full": true, "inherit_subset": true, "derived_from_parent": true, "fresh": true}
	subagentOutcomes   = map[string]bool{"completed": true, "failed": true, "cancelled": true, "timeout": true, "denied_at_spawn": true}
	skillLoadTriggers  = map[string]bool{"user": true, "agent_decision": true, "skill_composition": true, "system": true}
	skillUnloadReasons = map[string]bool{"session_end": true, "explicit_unload": true, "replaced": true, "error": true}
)

// lifecycleHook decodes and validates one lifecycle payload by method; it is
// the Hook() extension for this slice.
func (r *Request) lifecycleHook() (any, error) {
	switch r.Method {
	case MethodSessionStart:
		var p SessionStartPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.PolicyMode != "" && !policyModes[p.PolicyMode] {
			return nil, fmt.Errorf("acs: sessionStart policy_mode %q is not in the schema enum", p.PolicyMode)
		}
		return p, nil
	case MethodSessionEnd:
		var p SessionEndPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if !sessionEndReasons[p.Reason] {
			return nil, fmt.Errorf("acs: sessionEnd requires reason from the schema enum")
		}
		return p, nil
	case MethodTurnStart:
		var p TurnStartPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.TurnID == "" || !turnTriggers[p.TriggeredBy] {
			return nil, fmt.Errorf("acs: turnStart requires turn_id and triggered_by from the schema enum")
		}
		return p, nil
	case MethodTurnEnd:
		var p TurnEndPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.TurnID == "" || !turnOutcomes[p.Outcome] {
			return nil, fmt.Errorf("acs: turnEnd requires turn_id and outcome from the schema enum")
		}
		if p.Summary != nil {
			if err := p.Summary.Validate(); err != nil {
				return nil, fmt.Errorf("acs: turnEnd %w", err)
			}
		}
		return p, nil
	case MethodPreCompact:
		var p PreCompactPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if len(p.EntriesToCompact) == 0 || !compactTriggers[p.TriggeredBy] {
			return nil, fmt.Errorf("acs: preCompact requires entries_to_compact (non-empty) and triggered_by from the schema enum")
		}
		return p, nil
	case MethodPostCompact:
		var p PostCompactPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if err := p.Summary.Validate(); err != nil {
			return nil, fmt.Errorf("acs: postCompact %w", err)
		}
		if len(p.EntriesCompacted) == 0 || p.PreCompactChainHash == "" || p.PostCompactChainHash == "" {
			return nil, fmt.Errorf("acs: postCompact requires entries_compacted and both chain hashes")
		}
		return p, nil
	case MethodSubagentStart:
		var p SubagentStartPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.SubagentSessionID == "" || p.ParentSessionID == "" || p.ParentStepID == "" || !intentDerivations[p.IntentDerivation] {
			return nil, fmt.Errorf("acs: subagentStart requires subagent_session_id, parent_session_id, parent_step_id, and intent_derivation from the schema enum")
		}
		return p, nil
	case MethodSubagentStop:
		var p SubagentStopPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.SubagentSessionID == "" || !subagentOutcomes[p.Outcome] {
			return nil, fmt.Errorf("acs: subagentStop requires subagent_session_id and outcome from the schema enum")
		}
		if p.Summary != nil {
			if err := p.Summary.Validate(); err != nil {
				return nil, fmt.Errorf("acs: subagentStop %w", err)
			}
		}
		return p, nil
	case MethodSkillRegister:
		var p SkillRegisterPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.SkillID == "" {
			return nil, fmt.Errorf("acs: skillRegister requires skill_id")
		}
		if !digestAlgorithms[p.Definition.Digest.Algorithm] || p.Definition.Digest.Value == "" {
			return nil, fmt.Errorf("acs: skillRegister requires definition.digest (algorithm sha-256|sha-512, value)")
		}
		if p.DeclaredCapabilities == nil {
			return nil, fmt.Errorf("acs: skillRegister requires declared_capabilities (the least-privilege manifest; empty list allowed, absence is not)")
		}
		if p.RegistrationProvenance != nil {
			if err := p.RegistrationProvenance.Validate(); err != nil {
				return nil, fmt.Errorf("acs: skillRegister %w", err)
			}
		}
		return p, nil
	case MethodSkillLoad:
		var p SkillLoadPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.SkillID == "" || !skillLoadTriggers[p.LoadTrigger] {
			return nil, fmt.Errorf("acs: skillLoad requires skill_id and load_trigger from the schema enum")
		}
		if !digestAlgorithms[p.Digest.Algorithm] || p.Digest.Value == "" {
			return nil, fmt.Errorf("acs: skillLoad requires the loading artifact's digest")
		}
		if len(p.LoadPath) == 0 {
			return nil, fmt.Errorf("acs: skillLoad requires load_path (a direct load is a single element)")
		}
		for i, e := range p.LoadPath {
			if e.SkillID == "" {
				return nil, fmt.Errorf("acs: skillLoad load_path[%d] requires skill_id", i)
			}
		}
		return p, nil
	case MethodSkillUnload:
		var p SkillUnloadPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.SkillID == "" || !skillUnloadReasons[p.Reason] {
			return nil, fmt.Errorf("acs: skillUnload requires skill_id and reason from the schema enum")
		}
		return p, nil
	}
	return nil, fmt.Errorf("acs: %s is not a lifecycle hook", r.Method)
}

// isLifecycleMethod reports whether a method belongs to this slice.
func isLifecycleMethod(m string) bool {
	switch m {
	case MethodSessionStart, MethodSessionEnd, MethodTurnStart, MethodTurnEnd,
		MethodPreCompact, MethodPostCompact, MethodSubagentStart, MethodSubagentStop,
		MethodSkillRegister, MethodSkillLoad, MethodSkillUnload:
		return true
	}
	return false
}
