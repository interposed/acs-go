package acs

// AgBOM: the Inspect pillar's Agent Bill of Materials, and the two hooks that
// carry it (agbom/snapshot, agbom/changed). Shapes are grounded in the
// published v0.1.0 schemas (agbom/document.json, agbom/component.json,
// provenance.json, hooks/agbom-snapshot.json, hooks/agbom-changed.json on the
// integration branch). The document's optional agbom_hash is verified when
// present: lowercase-hex SHA-256 of the RFC 8785 (JCS) canonicalization of the
// document with the agbom_hash field removed, reusing the same canonicalizer
// as envelope signatures. A present-but-wrong hash is refused fail-closed.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// AgBOM hook methods (Inspect pillar).
const (
	MethodAgBOMSnapshot = "agbom/snapshot"
	MethodAgBOMChanged  = "agbom/changed"
)

// Provenance is the factual lineage label (provenance.json): populated by
// deterministic framework code at channel boundaries, never by the LLM.
// Trust classification is the Guardian's job against local policy; it is not
// a v0.1 wire field.
type Provenance struct {
	ProvenanceID string   `json:"provenance_id"`
	Origin       string   `json:"origin"`
	SourceID     string   `json:"source_id,omitempty"`
	DerivedFrom  []string `json:"derived_from,omitempty"`
}

var provenanceOrigins = map[string]bool{
	"user_input": true, "system": true, "tool_output": true, "retrieved": true,
	"agent_generated": true, "a2a_inbound": true, "external": true,
}

// Validate checks the schema's required fields and the origin enum.
func (p *Provenance) Validate() error {
	if p.ProvenanceID == "" {
		return fmt.Errorf("acs: provenance requires provenance_id")
	}
	if !provenanceOrigins[p.Origin] {
		return fmt.Errorf("acs: provenance origin %q is not in the schema enum", p.Origin)
	}
	return nil
}

// AgBOMAgent identifies the agent the document describes.
type AgBOMAgent struct {
	AgentID     string `json:"agent_id"`
	Name        string `json:"name,omitempty"`
	Version     string `json:"version,omitempty"`
	Vendor      string `json:"vendor,omitempty"`
	Description string `json:"description,omitempty"`
}

// AgBOM is the canonical document (agbom/document.json). Serializations
// (CycloneDX, SPDX, SWID) are derivations; the wire form is always this one.
type AgBOM struct {
	AgBOMVersion string      `json:"agbom_version"`
	Agent        AgBOMAgent  `json:"agent"`
	Components   []Component `json:"components"`
	GeneratedAt  string      `json:"generated_at,omitempty"`
	AgBOMHash    string      `json:"agbom_hash,omitempty"`
}

var (
	agbomVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	agbomHashRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate checks the document's required fields, every component, and that
// component ids are unique (ids are the document's only reference mechanism -
// an agent_capability or skill lists its tools by id - so a duplicate would
// make references ambiguous).
func (d *AgBOM) Validate() error {
	if !agbomVersionRe.MatchString(d.AgBOMVersion) {
		return fmt.Errorf("acs: agbom_version %q does not match the schema pattern", d.AgBOMVersion)
	}
	if d.Agent.AgentID == "" {
		return fmt.Errorf("acs: agbom requires agent.agent_id")
	}
	if d.Components == nil {
		return fmt.Errorf("acs: agbom requires components")
	}
	if d.AgBOMHash != "" && !agbomHashRe.MatchString(d.AgBOMHash) {
		return fmt.Errorf("acs: agbom_hash is not lowercase-hex SHA-256")
	}
	seen := make(map[string]bool, len(d.Components))
	for i := range d.Components {
		c := &d.Components[i]
		if err := c.Validate(); err != nil {
			return fmt.Errorf("acs: components[%d]: %w", i, err)
		}
		if seen[c.ID] {
			return fmt.Errorf("acs: components[%d]: duplicate component id %q", i, c.ID)
		}
		seen[c.ID] = true
	}
	return nil
}

// VerifyAgBOMHash checks a raw canonical AgBOM document's agbom_hash when it
// carries one: SHA-256 over the JCS canonicalization of the document with the
// agbom_hash field removed. A document without the field passes (the hash is
// RECOMMENDED, not required); a document with a wrong one is refused.
func VerifyAgBOMHash(raw json.RawMessage) error {
	// Decode with UseNumber so integers stay json.Number: the canonicalizer
	// deliberately refuses floats rather than risk an incorrect ES6 float
	// serialization (a silent hash bypass), and float64 would turn every
	// integer into one.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("acs: agbom: %w", err)
	}
	// The struct decode that consumers use matches keys case-insensitively,
	// so a hash under "Agbom_hash" would populate AgBOM.AgBOMHash while this
	// exact-key lookup missed it, silently skipping verification (audit
	// finding run-5 acs-go:agbom:case-variant-agbom_hash-key-skips-hash-
	// verification). Refuse case-variant spellings outright.
	for key := range doc {
		if key != "agbom_hash" && strings.EqualFold(key, "agbom_hash") {
			return fmt.Errorf("acs: agbom member %q matches agbom_hash by case folding; canonical spelling required", key)
		}
	}
	want, ok := doc["agbom_hash"].(string)
	if !ok || want == "" {
		return nil
	}
	delete(doc, "agbom_hash")
	canon, err := canonicalize(doc)
	if err != nil {
		return fmt.Errorf("acs: agbom canonicalize: %w", err)
	}
	sum := sha256.Sum256(canon)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("acs: agbom_hash mismatch: document hashes to %s, not %s", got, want)
	}
	return nil
}

// Component is one entry in the AgBOM (agbom/component.json), discriminated by
// Type; the allOf table there decides which fields each type requires.
type Component struct {
	ID                     string                 `json:"id"`
	Type                   string                 `json:"type"`
	Name                   string                 `json:"name,omitempty"`
	Version                string                 `json:"version,omitempty"`
	Provider               string                 `json:"provider,omitempty"`
	Endpoint               string                 `json:"endpoint,omitempty"`
	RegistrationProvenance *Provenance            `json:"registration_provenance,omitempty"`
	ModelFields            *ModelFields           `json:"model_fields,omitempty"`
	MCPServerFields        *MCPServerFields       `json:"mcp_server_fields,omitempty"`
	A2APeerFields          *A2APeerFields         `json:"a2a_peer_fields,omitempty"`
	ToolFields             *ToolFields            `json:"tool_fields,omitempty"`
	KnowledgeSourceFields  *KnowledgeSourceFields `json:"knowledge_source_fields,omitempty"`
	MemoryStoreFields      *MemoryStoreFields     `json:"memory_store_fields,omitempty"`
	AgentCapabilityFields  *AgentCapabilityFields `json:"agent_capability_fields,omitempty"`
	SkillFields            *SkillFields           `json:"skill_fields,omitempty"`
}

// ModelFields is required for type "model".
type ModelFields struct {
	ContextWindow *int            `json:"context_window"`
	Args          json.RawMessage `json:"args,omitempty"`
}

// MCPServerFields is required for type "mcp_server".
type MCPServerFields struct {
	Tools []string `json:"tools"`
}

// A2APeerFields is required for type "a2a_peer".
type A2APeerFields struct {
	ProtocolVersion string `json:"protocol_version"`
	AgentCardRef    string `json:"agent_card_ref,omitempty"`
}

// ToolFields is required for type "tool".
type ToolFields struct {
	Capability string `json:"capability"`
}

// KnowledgeSourceFields is required for type "knowledge_source".
type KnowledgeSourceFields struct {
	SourceType string `json:"source_type"`
	SchemaRef  string `json:"schema_ref,omitempty"`
}

// MemoryStoreFields is required for type "memory_store".
type MemoryStoreFields struct {
	Scope      string `json:"scope"`
	StoreType  string `json:"store_type"`
	Path       string `json:"path,omitempty"`
	WindowSize *int   `json:"window_size,omitempty"`
}

// AgentCapabilityFields is required for type "agent_capability"; references
// other components in the same AgBOM by id.
type AgentCapabilityFields struct {
	Description string   `json:"description"`
	Tools       []string `json:"tools,omitempty"`
	MCPServers  []string `json:"mcp_servers,omitempty"`
	A2APeers    []string `json:"a2a_peers,omitempty"`
}

// SkillFields is required for type "skill". A skill differs from an
// agent_capability in carrying a definition artifact - the surface attackers
// poison - persisted here only as a reference and integrity digest, never a body.
type SkillFields struct {
	Description          string          `json:"description"`
	Definition           SkillDefinition `json:"definition"`
	DeclaredCapabilities []string        `json:"declared_capabilities,omitempty"`
	Tools                []string        `json:"tools,omitempty"`
	MCPServers           []string        `json:"mcp_servers,omitempty"`
	A2APeers             []string        `json:"a2a_peers,omitempty"`
	Models               []string        `json:"models,omitempty"`
	ComposedSkills       []string        `json:"composed_skills,omitempty"`
}

// SkillDefinition is the reference and digest of a skill's COMPLETE loadable
// artifact (bundled model files and adapters included, not only text).
type SkillDefinition struct {
	Ref    string `json:"ref"`
	Digest Digest `json:"digest"`
}

// Digest is an integrity digest over a complete artifact.
type Digest struct {
	Algorithm string `json:"algorithm"` // sha-256 | sha-512
	Value     string `json:"value"`
}

var (
	knowledgeSourceTypes = map[string]bool{"vector_db": true, "search_index": true, "knowledge_base": true, "web_search": true, "other": true}
	memoryScopes         = map[string]bool{"session": true, "user": true, "tenant": true, "global": true}
	digestAlgorithms     = map[string]bool{"sha-256": true, "sha-512": true}
)

// Validate enforces the component's base requirements and the allOf table's
// per-type required fields. Anything the table requires that is missing or
// out of its enum is an error - a component the schema rejects never counts
// as inventoried.
func (c *Component) Validate() error {
	if c.ID == "" {
		return fmt.Errorf("component requires id")
	}
	if c.RegistrationProvenance != nil {
		if err := c.RegistrationProvenance.Validate(); err != nil {
			return err
		}
	}
	need := func(field, value string) error {
		if value == "" {
			return fmt.Errorf("component type %q requires %s", c.Type, field)
		}
		return nil
	}
	switch c.Type {
	case "model":
		for f, v := range map[string]string{"name": c.Name, "version": c.Version, "provider": c.Provider, "endpoint": c.Endpoint} {
			if err := need(f, v); err != nil {
				return err
			}
		}
		if c.ModelFields == nil || c.ModelFields.ContextWindow == nil {
			return fmt.Errorf("component type model requires model_fields.context_window")
		}
		if *c.ModelFields.ContextWindow < 0 {
			return fmt.Errorf("model context_window must be >= 0")
		}
	case "mcp_server":
		for f, v := range map[string]string{"name": c.Name, "version": c.Version, "endpoint": c.Endpoint} {
			if err := need(f, v); err != nil {
				return err
			}
		}
		if c.MCPServerFields == nil || c.MCPServerFields.Tools == nil {
			return fmt.Errorf("component type mcp_server requires mcp_server_fields.tools")
		}
	case "a2a_peer":
		if err := need("endpoint", c.Endpoint); err != nil {
			return err
		}
		if c.A2APeerFields == nil || c.A2APeerFields.ProtocolVersion == "" {
			return fmt.Errorf("component type a2a_peer requires a2a_peer_fields.protocol_version")
		}
	case "tool":
		for f, v := range map[string]string{"name": c.Name, "version": c.Version, "provider": c.Provider} {
			if err := need(f, v); err != nil {
				return err
			}
		}
		if c.ToolFields == nil || c.ToolFields.Capability == "" {
			return fmt.Errorf("component type tool requires tool_fields.capability")
		}
	case "knowledge_source":
		if err := need("name", c.Name); err != nil {
			return err
		}
		if c.KnowledgeSourceFields == nil || !knowledgeSourceTypes[c.KnowledgeSourceFields.SourceType] {
			return fmt.Errorf("component type knowledge_source requires knowledge_source_fields.source_type from the schema enum")
		}
	case "memory_store":
		if err := need("name", c.Name); err != nil {
			return err
		}
		if c.MemoryStoreFields == nil || !memoryScopes[c.MemoryStoreFields.Scope] || c.MemoryStoreFields.StoreType == "" {
			return fmt.Errorf("component type memory_store requires memory_store_fields.scope (session|user|tenant|global) and store_type")
		}
	case "agent_capability":
		if err := need("name", c.Name); err != nil {
			return err
		}
		if c.AgentCapabilityFields == nil || c.AgentCapabilityFields.Description == "" {
			return fmt.Errorf("component type agent_capability requires agent_capability_fields.description")
		}
	case "skill":
		if err := need("name", c.Name); err != nil {
			return err
		}
		sf := c.SkillFields
		if sf == nil || sf.Description == "" {
			return fmt.Errorf("component type skill requires skill_fields.description")
		}
		if sf.Definition.Ref == "" {
			return fmt.Errorf("component type skill requires skill_fields.definition.ref")
		}
		if !digestAlgorithms[sf.Definition.Digest.Algorithm] || sf.Definition.Digest.Value == "" {
			return fmt.Errorf("skill definition digest requires algorithm (sha-256|sha-512) and value")
		}
	default:
		return fmt.Errorf("component type %q is not in the schema enum", c.Type)
	}
	return nil
}

// AgBOMSnapshot is the agbom/snapshot payload: the full inventory, emitted
// once per session after sessionStart and re-emitted after renegotiation.
// RawAgBOM keeps the document's received bytes so the agbom_hash is verified
// over what was sent, never a re-marshaled struct.
type AgBOMSnapshot struct {
	AgBOM    AgBOM
	RawAgBOM json.RawMessage
	Trigger  string
}

var snapshotTriggers = map[string]bool{"session_start": true, "renegotiation": true, "policy_request": true}

// AgBOMSnapshot decodes and validates the agbom/snapshot payload, including
// the hash check. Any error is a fail-closed deny at the guardian.
func (r *Request) AgBOMSnapshot() (*AgBOMSnapshot, error) {
	var wire struct {
		AgBOM   json.RawMessage `json:"agbom"`
		Trigger string          `json:"trigger,omitempty"`
	}
	if err := json.Unmarshal(r.Params.Payload, &wire); err != nil {
		return nil, err
	}
	if len(wire.AgBOM) == 0 {
		return nil, fmt.Errorf("acs: agbom/snapshot requires agbom")
	}
	if wire.Trigger != "" && !snapshotTriggers[wire.Trigger] {
		return nil, fmt.Errorf("acs: agbom/snapshot trigger %q is not in the schema enum", wire.Trigger)
	}
	s := &AgBOMSnapshot{RawAgBOM: wire.AgBOM, Trigger: wire.Trigger}
	if err := json.Unmarshal(wire.AgBOM, &s.AgBOM); err != nil {
		return nil, err
	}
	if err := s.AgBOM.Validate(); err != nil {
		return nil, err
	}
	if err := VerifyAgBOMHash(wire.AgBOM); err != nil {
		return nil, err
	}
	return s, nil
}

// AgBOMRemoval names a removed component (full record not needed).
type AgBOMRemoval struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// AgBOMChange is one changed component, before and after.
type AgBOMChange struct {
	ID     string    `json:"id"`
	Type   string    `json:"type"`
	Before Component `json:"before"`
	After  Component `json:"after"`
}

// AgBOMDiff is the incremental change set. Applying it MUST produce the AgBOM
// a fresh snapshot would show; that equivalence is the agent's obligation and
// the Guardian's to cross-check when it keeps the previous snapshot.
type AgBOMDiff struct {
	Added   []Component    `json:"added,omitempty"`
	Removed []AgBOMRemoval `json:"removed,omitempty"`
	Changed []AgBOMChange  `json:"changed,omitempty"`
}

// AgBOMChanged is the agbom/changed payload: a mid-session mutation, as a diff
// XOR a full re-snapshot (the schema's oneOf).
type AgBOMChanged struct {
	Diff            *AgBOMDiff
	FullSnapshot    *AgBOM
	RawFullSnapshot json.RawMessage
	Reason          string
	TriggerStepID   string
}

var changeReasons = map[string]bool{
	"component_added": true, "component_removed": true, "component_upgraded": true,
	"configuration_changed": true, "discovery": true, "user_action": true, "policy_action": true,
}

// AgBOMChanged decodes and validates the agbom/changed payload. The oneOf is
// enforced strictly: exactly one of diff or full_snapshot, a diff with at
// least one change list, every carried component valid.
func (r *Request) AgBOMChanged() (*AgBOMChanged, error) {
	var wire struct {
		Diff          *AgBOMDiff      `json:"diff,omitempty"`
		FullSnapshot  json.RawMessage `json:"full_snapshot,omitempty"`
		Reason        string          `json:"reason,omitempty"`
		TriggerStepID string          `json:"trigger_step_id,omitempty"`
	}
	if err := json.Unmarshal(r.Params.Payload, &wire); err != nil {
		return nil, err
	}
	if (wire.Diff == nil) == (len(wire.FullSnapshot) == 0) {
		return nil, fmt.Errorf("acs: agbom/changed requires exactly one of diff or full_snapshot")
	}
	if wire.Reason != "" && !changeReasons[wire.Reason] {
		return nil, fmt.Errorf("acs: agbom/changed reason %q is not in the schema enum", wire.Reason)
	}
	ch := &AgBOMChanged{Reason: wire.Reason, TriggerStepID: wire.TriggerStepID}
	if wire.Diff != nil {
		d := wire.Diff
		if d.Added == nil && d.Removed == nil && d.Changed == nil {
			return nil, fmt.Errorf("acs: agbom/changed diff requires at least one of added, removed, changed")
		}
		for i := range d.Added {
			if err := d.Added[i].Validate(); err != nil {
				return nil, fmt.Errorf("acs: diff.added[%d]: %w", i, err)
			}
		}
		for i, rm := range d.Removed {
			if rm.ID == "" || rm.Type == "" {
				return nil, fmt.Errorf("acs: diff.removed[%d] requires id and type", i)
			}
		}
		for i := range d.Changed {
			e := &d.Changed[i]
			if e.ID == "" || e.Type == "" {
				return nil, fmt.Errorf("acs: diff.changed[%d] requires id and type", i)
			}
			if err := e.Before.Validate(); err != nil {
				return nil, fmt.Errorf("acs: diff.changed[%d].before: %w", i, err)
			}
			if err := e.After.Validate(); err != nil {
				return nil, fmt.Errorf("acs: diff.changed[%d].after: %w", i, err)
			}
		}
		ch.Diff = d
		return ch, nil
	}
	ch.RawFullSnapshot = wire.FullSnapshot
	var doc AgBOM
	if err := json.Unmarshal(wire.FullSnapshot, &doc); err != nil {
		return nil, err
	}
	if err := doc.Validate(); err != nil {
		return nil, err
	}
	if err := VerifyAgBOMHash(wire.FullSnapshot); err != nil {
		return nil, err
	}
	ch.FullSnapshot = &doc
	return ch, nil
}

// InventoryDecider is the optional extension a Decider implements to gate the
// AgBOM hooks: deny a session whose component graph carries a banned model,
// tool, peer, or knowledge source, or refuse a mid-session hot-swap. Without
// it the guardian answers an explicit observed-not-gated allow - after full
// schema validation, which stays fail-closed either way.
type InventoryDecider interface {
	DecideAgBOMSnapshot(ctx context.Context, env *Request, s *AgBOMSnapshot) (Verdict, error)
	DecideAgBOMChanged(ctx context.Context, env *Request, ch *AgBOMChanged) (Verdict, error)
}
