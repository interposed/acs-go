package acs

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"
)

func inspectFixture() *AgBOM {
	cw := 200000
	return &AgBOM{
		AgBOMVersion: "0.1.0",
		Agent:        AgBOMAgent{AgentID: "agent-7", Name: "coder", Version: "1.0"},
		GeneratedAt:  "2026-11-14T12:00:00Z",
		Components: []Component{
			{ID: "m1", Type: "model", Name: "claude", Version: "5", Provider: "anthropic",
				Endpoint: "https://api.anthropic.com", ModelFields: &ModelFields{ContextWindow: &cw}},
			{ID: "t1", Type: "tool", Name: "bash", Version: "1", Provider: "host",
				ToolFields:             &ToolFields{Capability: "process.execute"},
				RegistrationProvenance: &Provenance{ProvenanceID: "p1", Origin: "system"}},
			{ID: "srv1", Type: "mcp_server", Name: "files", Version: "2", Endpoint: "https://mcp.local",
				MCPServerFields: &MCPServerFields{Tools: []string{"t1"}}},
			{ID: "cap1", Type: "agent_capability", Name: "coding",
				AgentCapabilityFields: &AgentCapabilityFields{Description: "writes code", Tools: []string{"t1"}, MCPServers: []string{"srv1"}}},
			{ID: "sk1", Type: "skill", Name: "deploy",
				SkillFields: &SkillFields{Description: "deploys", Tools: []string{"t1"},
					Definition: SkillDefinition{Ref: "file:///skills/deploy", Digest: Digest{Algorithm: "sha-256", Value: "aabbcc"}}}},
		},
	}
}

// TestCycloneDXFollowsTheNormativeTypeTable pins the mapping: model is a
// machine-learning-model, servers are services, an agent_capability is a
// composition and never a component, a skill carries its digest as a hash and
// its refs as a composition, and provenance travels as acs:* properties.
func TestCycloneDXFollowsTheNormativeTypeTable(t *testing.T) {
	out, err := RenderCycloneDX(inspectFixture())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var bom map[string]any
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.6" {
		t.Fatalf("header = %v %v", bom["bomFormat"], bom["specVersion"])
	}
	types := map[string]string{}
	var skill map[string]any
	for _, c := range bom["components"].([]any) {
		m := c.(map[string]any)
		types[m["bom-ref"].(string)] = m["type"].(string)
		if m["bom-ref"] == "sk1" {
			skill = m
		}
		if m["bom-ref"] == "cap1" {
			t.Error("an agent_capability must be a composition, not a component")
		}
	}
	if types["m1"] != "machine-learning-model" || types["srv1"] != "service" || types["t1"] != "application" {
		t.Errorf("type table broken: %v", types)
	}
	h := skill["hashes"].([]any)[0].(map[string]any)
	if h["alg"] != "SHA-256" || h["content"] != "aabbcc" {
		t.Errorf("skill hash = %v", h)
	}
	comps := bom["compositions"].([]any)
	if len(comps) != 2 {
		t.Fatalf("compositions = %d, want capability + skill", len(comps))
	}
	if !strings.Contains(string(out), "acs:provenance:origin") {
		t.Error("registration provenance must travel as an acs:provenance property")
	}
}

// TestSPDXGraphCarriesTheRelationships pins the SPDX wiring: AIPackage for
// the model, contains for capability and skill, exposes for the MCP server,
// and a verified checksum on the skill.
func TestSPDXGraphCarriesTheRelationships(t *testing.T) {
	out, err := RenderSPDX(inspectFixture())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		`"spdx:AIPackage"`, `"spdx:Service"`, `"spdx:Bundle"`,
		`"relationshipType": "contains"`, `"relationshipType": "exposes"`,
		`"hashValue": "aabbcc"`, `"@graph"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("SPDX output lacks %s", want)
		}
	}
}

// TestSWIDIsWellFormedAndCarriesTheDigest pins the SWID shape: parseable XML,
// the agent as the root tag, corpus on the capability, and the skill digest
// as a Payload File hash.
func TestSWIDIsWellFormedAndCarriesTheDigest(t *testing.T) {
	out, err := RenderSWID(inspectFixture())
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	dec := xml.NewDecoder(strings.NewReader(string(out)))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("not well-formed XML: %v", err)
		}
	}
	s := string(out)
	for _, want := range []string{
		`tagId="agent-7"`, `corpus="true"`, `SHA256:hash="aabbcc"`,
		`<Link rel="requires" href="t1"/>`, `role="softwareCreator"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("SWID output lacks %s", want)
		}
	}
}

// TestRenderAgBOMRefusesUnknownFormats pins the dispatch contract and that an
// invalid document is refused by every renderer.
func TestRenderAgBOMRefusesUnknownFormats(t *testing.T) {
	if _, err := RenderAgBOM("yaml", inspectFixture()); err == nil {
		t.Fatal("unknown serialization accepted")
	}
	bad := &AgBOM{AgBOMVersion: "nope"}
	for _, f := range AgBOMSerializations {
		if _, err := RenderAgBOM(f, bad); err == nil {
			t.Errorf("%s rendered an invalid document", f)
		}
	}
}
