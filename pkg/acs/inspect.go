package acs

// Inspect serializations: deterministic derivations of the canonical AgBOM
// into the three v0.1.0 targets the published inspect/format-mapping.json
// names - CycloneDX 1.6 JSON, SPDX 3.0 JSON-LD, and SWID (ISO/IEC 19770-2)
// XML. The mapping's type tables and structural rules are followed verbatim;
// the wire form stays the canonical document (the Observed Agent never sends
// these), and a Guardian renders them on request from downstream consumers.
// Provenance facts travel as acs:provenance:* properties; trust
// classification is local policy and is never exported.

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"sort"
	"strings"
)

// AgBOMSerializations names the serializations this package renders, in the
// handshake's agbom_serializations_supported vocabulary.
var AgBOMSerializations = []string{"cyclonedx-1.6", "spdx-3.0", "swid"}

// cycloneDXType is the normative component-type table.
var cycloneDXType = map[string]string{
	"model":            "machine-learning-model",
	"mcp_server":       "service",
	"a2a_peer":         "service",
	"knowledge_source": "service",
	"tool":             "application",
	"memory_store":     "data",
	"skill":            "application",
	// agent_capability is represented as a composition, not a component.
}

// RenderCycloneDX renders the canonical AgBOM as CycloneDX 1.6 JSON.
func RenderCycloneDX(d *AgBOM) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	components := []map[string]any{}
	compositions := []map[string]any{}
	for i := range d.Components {
		c := &d.Components[i]
		if c.Type == "agent_capability" {
			compositions = append(compositions, map[string]any{
				"bom-ref":    c.ID,
				"aggregate":  "complete",
				"assemblies": capabilityRefs(c.AgentCapabilityFields.Tools, c.AgentCapabilityFields.MCPServers, c.AgentCapabilityFields.A2APeers),
			})
			continue
		}
		entry := map[string]any{
			"bom-ref": c.ID,
			"type":    cycloneDXType[c.Type],
		}
		if c.Name != "" {
			entry["name"] = c.Name
		}
		if c.Version != "" {
			entry["version"] = c.Version
		}
		if c.Provider != "" {
			entry["publisher"] = c.Provider
		}
		props := []map[string]string{}
		if c.Endpoint != "" {
			props = append(props, map[string]string{"name": "acs:endpoint", "value": c.Endpoint})
		}
		if rp := c.RegistrationProvenance; rp != nil {
			props = append(props, map[string]string{"name": "acs:provenance:origin", "value": rp.Origin})
			if rp.SourceID != "" {
				props = append(props, map[string]string{"name": "acs:provenance:source_id", "value": rp.SourceID})
			}
		}
		if len(props) > 0 {
			entry["properties"] = props
		}
		if c.Type == "skill" {
			sf := c.SkillFields
			entry["hashes"] = []map[string]string{{
				"alg":     cycloneDXHashAlg(sf.Definition.Digest.Algorithm),
				"content": sf.Definition.Digest.Value,
			}}
			compositions = append(compositions, map[string]any{
				"bom-ref":    c.ID,
				"aggregate":  "complete",
				"assemblies": capabilityRefs(sf.Tools, sf.MCPServers, sf.A2APeers, sf.ComposedSkills, sf.Models),
			})
		}
		components = append(components, entry)
	}
	bom := map[string]any{
		"bomFormat":   "CycloneDX",
		"specVersion": "1.6",
		"version":     1,
		"metadata": map[string]any{
			"tools": []map[string]string{bomGenerator(d)},
		},
		"components": components,
	}
	if d.GeneratedAt != "" {
		bom["metadata"].(map[string]any)["timestamp"] = d.GeneratedAt
	}
	if len(compositions) > 0 {
		bom["compositions"] = compositions
	}
	return json.MarshalIndent(bom, "", " ")
}

func bomGenerator(d *AgBOM) map[string]string {
	g := map[string]string{"name": d.Agent.AgentID}
	if d.Agent.Name != "" {
		g["name"] = d.Agent.Name
	}
	if d.Agent.Version != "" {
		g["version"] = d.Agent.Version
	}
	return g
}

func cycloneDXHashAlg(a string) string {
	if a == "sha-512" {
		return "SHA-512"
	}
	return "SHA-256"
}

func capabilityRefs(lists ...[]string) []string {
	refs := []string{}
	for _, l := range lists {
		refs = append(refs, l...)
	}
	sort.Strings(refs)
	return refs
}

// spdxType is the normative element-type table.
var spdxType = map[string]string{
	"model":            "spdx:AIPackage",
	"tool":             "spdx:SoftwarePackage",
	"mcp_server":       "spdx:Service",
	"a2a_peer":         "spdx:Service",
	"knowledge_source": "spdx:Service",
	"memory_store":     "spdx:DatasetPackage",
	"agent_capability": "spdx:Bundle",
	"skill":            "spdx:SoftwarePackage",
}

func spdxID(componentID string) string { return "urn:acs:component:" + componentID }

// RenderSPDX renders the canonical AgBOM as SPDX 3.0 JSON-LD: one Element per
// component, wired with CONTAINS and EXPOSES relationships per the mapping.
func RenderSPDX(d *AgBOM) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	graph := []map[string]any{}
	creation := map[string]any{
		"type":      "CreationInfo",
		"@id":       "_:creation",
		"createdBy": []string{"urn:acs:agent:" + d.Agent.AgentID},
	}
	if d.GeneratedAt != "" {
		creation["created"] = d.GeneratedAt
	}
	if d.AgBOMHash != "" {
		creation["comment"] = "agbom_hash:" + d.AgBOMHash
	}
	graph = append(graph, creation)
	rels := []map[string]any{}
	addRel := func(from string, relType string, to []string) {
		if len(to) == 0 {
			return
		}
		targets := make([]string, len(to))
		for i, t := range to {
			targets[i] = spdxID(t)
		}
		rels = append(rels, map[string]any{
			"type":             "Relationship",
			"spdxId":           fmt.Sprintf("urn:acs:rel:%s:%s:%d", from, relType, len(rels)),
			"from":             spdxID(from),
			"relationshipType": relType,
			"to":               targets,
			"creationInfo":     "_:creation",
		})
	}
	for i := range d.Components {
		c := &d.Components[i]
		el := map[string]any{
			"type":         spdxType[c.Type],
			"spdxId":       spdxID(c.ID),
			"creationInfo": "_:creation",
		}
		if c.Name != "" {
			el["name"] = c.Name
		}
		if c.Version != "" {
			el["software_packageVersion"] = c.Version
		}
		switch c.Type {
		case "skill":
			sf := c.SkillFields
			el["verifiedUsing"] = []map[string]any{{
				"type":      "Hash",
				"algorithm": strings.ReplaceAll(sf.Definition.Digest.Algorithm, "-", ""),
				"hashValue": sf.Definition.Digest.Value,
			}}
			addRel(c.ID, "contains", capabilityRefs(sf.Tools, sf.MCPServers, sf.A2APeers, sf.ComposedSkills))
		case "agent_capability":
			f := c.AgentCapabilityFields
			addRel(c.ID, "contains", capabilityRefs(f.Tools, f.MCPServers, f.A2APeers))
		case "mcp_server":
			addRel(c.ID, "exposes", c.MCPServerFields.Tools)
		}
		graph = append(graph, el)
	}
	graph = append(graph, rels...)
	doc := map[string]any{
		"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
		"@graph":   graph,
	}
	return json.MarshalIndent(doc, "", " ")
}

// RenderSWID renders the canonical AgBOM as SWID (ISO/IEC 19770-2) XML: a
// root SoftwareIdentity for the agent wrapping one per component, with
// requires-links for capabilities and skills and the skill digest as a
// Payload File hash.
func RenderSWID(d *AgBOM) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	var b strings.Builder
	esc := func(s string) string {
		var e strings.Builder
		_ = xml.EscapeText(&e, []byte(s))
		return e.String()
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<SoftwareIdentity xmlns="http://standards.iso.org/iso/19770/-2/2015/schema.xsd" tagId=%q name=%q`, esc(d.Agent.AgentID), esc(firstNonEmpty(d.Agent.Name, d.Agent.AgentID)))
	if d.Agent.Version != "" {
		fmt.Fprintf(&b, ` version=%q`, esc(d.Agent.Version))
	}
	b.WriteString(">\n")
	for i := range d.Components {
		c := &d.Components[i]
		fmt.Fprintf(&b, ` <SoftwareIdentity tagId=%q name=%q`, esc(c.ID), esc(firstNonEmpty(c.Name, c.ID)))
		if c.Version != "" {
			fmt.Fprintf(&b, ` version=%q`, esc(c.Version))
		}
		if c.Type == "agent_capability" {
			b.WriteString(` corpus="true"`)
		}
		b.WriteString(">\n")
		if c.Provider != "" {
			fmt.Fprintf(&b, `  <Entity role="softwareCreator" name=%q/>`+"\n", esc(c.Provider))
		}
		if c.Endpoint != "" {
			fmt.Fprintf(&b, `  <Meta location=%q/>`+"\n", esc(c.Endpoint))
		}
		var requires []string
		switch c.Type {
		case "agent_capability":
			f := c.AgentCapabilityFields
			requires = capabilityRefs(f.Tools, f.MCPServers, f.A2APeers)
		case "skill":
			sf := c.SkillFields
			requires = capabilityRefs(sf.Tools, sf.MCPServers, sf.A2APeers, sf.ComposedSkills)
			attr := "SHA256:hash"
			if sf.Definition.Digest.Algorithm == "sha-512" {
				attr = "SHA512:hash"
			}
			fmt.Fprintf(&b, `  <Payload><File name=%q %s=%q/></Payload>`+"\n", esc(firstNonEmpty(sf.Definition.Ref, c.ID)), attr, esc(sf.Definition.Digest.Value))
		}
		for _, r := range requires {
			fmt.Fprintf(&b, `  <Link rel="requires" href=%q/>`+"\n", esc(r))
		}
		b.WriteString(" </SoftwareIdentity>\n")
	}
	b.WriteString("</SoftwareIdentity>\n")
	return []byte(b.String()), nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// RenderAgBOM dispatches by the handshake's serialization name.
func RenderAgBOM(format string, d *AgBOM) ([]byte, error) {
	switch format {
	case "cyclonedx-1.6":
		return RenderCycloneDX(d)
	case "spdx-3.0":
		return RenderSPDX(d)
	case "swid":
		return RenderSWID(d)
	}
	return nil, fmt.Errorf("acs: unknown AgBOM serialization %q (supported: %s)", format, strings.Join(AgBOMSerializations, ", "))
}
