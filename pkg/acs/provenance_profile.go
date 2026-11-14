package acs

// The ACS-Provenance strict gate. Two layers, said plainly (run-6 finding
// acs-go:provenance_profile:ungated-data-bearing-members-launder-unlabeled-
// data - the earlier header overclaimed):
//
// 1. The PUBLISHED strict variants (hooks/*.acs-provenance.json) constrain
//    exactly one member per hook - arguments, outputs, content, results,
//    query+results, content - and this gate enforces them verbatim.
// 2. A DOCUMENTED STRICT SUPERSET: the profile's stated purpose is that
//    unlabeled data never reaches the decider, yet several published
//    payloads carry data-bearing members the variants do not constrain. A
//    deployment claiming the profile here therefore also refuses the
//    unlabelable free-form members (toolCallRequest raw_command and intent,
//    memoryStore metadata, agentResponse reasoning) and requires the
//    labelable ones to be labeled (memoryContextRetrieval query, like the
//    knowledge query). This exceeds the published schemas on purpose; a
//    conformant-but-unlabeled sender is refused with a reason that says so.
//
// ACS-Core deployments validate the base schemas instead; this runs only
// under RequireProvenance, and then fails closed.

import (
	"encoding/json"
	"fmt"
	"strings"
)

// rejectCaseVariantKeys refuses any member of obj whose name matches one of
// the gated member names case-insensitively but not exactly. The strict gates
// in this file (and the agbom_hash check) look members up by exact map key,
// while every consumer decodes the same payload into structs, where
// encoding/json matches field names case-insensitively - so "Arguments" or
// "Content" would pass the gate unseen and still reach the Decider as data
// (audit finding run-5 acs-go:provenance_profile:case-variant-key-bypasses-
// strict-provenance-gate). A case-variant spelling of a gated member is
// therefore refused outright, never resolved.
func rejectCaseVariantKeys(obj map[string]json.RawMessage, names ...string) error {
	for key := range obj {
		for _, want := range names {
			if key != want && strings.EqualFold(key, want) {
				return fmt.Errorf("member %q matches gated member %q by case folding; the strict profile refuses case-variant spellings", key, want)
			}
		}
	}
	return nil
}

// provenanceRequired names, per method, which payload members the strict
// variant extends. Empty means the method has no strict variant.
func validateProvenanceProfile(method string, payload json.RawMessage) error {
	var p map[string]json.RawMessage
	if err := json.Unmarshal(payload, &p); err != nil {
		return err
	}
	if err := rejectCaseVariantKeys(p, "arguments", "content", "results", "query", "outputs", "raw_command", "intent", "reasoning", "metadata"); err != nil {
		return err
	}
	switch method {
	case MethodToolCallRequest:
		// Strict superset: raw_command and intent are free-form members with
		// no labelable shape; present, they are unlabeled data headed for
		// the decision core (raw_command is the exec bridge's primary input).
		if len(p["raw_command"]) > 0 {
			return fmt.Errorf("raw_command carries unlabelable free text; the strict profile refuses it (use labeled arguments)")
		}
		if len(p["intent"]) > 0 {
			return fmt.Errorf("intent carries unlabelable free text; the strict profile refuses it")
		}
		// Every argument value is an object carrying value + provenance.
		var args map[string]json.RawMessage
		if len(p["arguments"]) > 0 {
			if err := json.Unmarshal(p["arguments"], &args); err != nil {
				return fmt.Errorf("arguments: %w", err)
			}
		}
		for name, raw := range args {
			if err := requireValueProvenance(raw, false); err != nil {
				return fmt.Errorf("argument %q: %w", name, err)
			}
		}
		return nil
	case MethodToolCallResult:
		return eachRequiresProvenance(p["outputs"], "outputs", false)
	case MethodUserMessage:
		return eachRequiresProvenance(p["content"], "content", true)
	case MethodAgentResponse:
		// Strict superset: reasoning is free text outside the content items.
		if len(p["reasoning"]) > 0 {
			return fmt.Errorf("reasoning carries unlabelable free text; the strict profile refuses it")
		}
		return eachRequiresProvenance(p["content"], "content", true)
	case MethodKnowledgeRetrieval:
		if err := requireValueProvenance(p["query"], false); err != nil {
			return fmt.Errorf("query: %w", err)
		}
		return eachRequiresProvenance(p["results"], "results", false)
	case MethodMemoryContextRetrieval:
		// Strict superset: the published variant constrains only results, but
		// the query is labelable data; require the label like the knowledge
		// query's.
		if len(p["query"]) > 0 {
			if err := requireValueProvenance(p["query"], false); err != nil {
				return fmt.Errorf("query: %w", err)
			}
		}
		return eachRequiresProvenance(p["results"], "results", false)
	case MethodMemoryStore:
		// Strict superset: metadata is an unbounded free-form object.
		if len(p["metadata"]) > 0 {
			return fmt.Errorf("metadata carries unlabelable free-form data; the strict profile refuses it")
		}
		if err := requireValueProvenance(p["content"], false); err != nil {
			return fmt.Errorf("content: %w", err)
		}
		return nil
	}
	return nil // no strict variant published for this method
}

// requireValueProvenance checks one member object for value + (typed, valid)
// provenance; withType additionally requires the content item's type.
func requireValueProvenance(raw json.RawMessage, withType bool) error {
	if len(raw) == 0 {
		return fmt.Errorf("missing")
	}
	var m struct {
		Type       string          `json:"type"`
		Value      json.RawMessage `json:"value"`
		Provenance *Provenance     `json:"provenance"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if withType && m.Type == "" {
		return fmt.Errorf("requires type")
	}
	if len(m.Value) == 0 {
		return fmt.Errorf("requires value")
	}
	if m.Provenance == nil {
		return fmt.Errorf("requires provenance")
	}
	return m.Provenance.Validate()
}

func eachRequiresProvenance(raw json.RawMessage, field string, withType bool) error {
	if len(raw) == 0 {
		return nil // the base schema decides whether the array itself is required
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	for i, it := range items {
		if err := requireValueProvenance(it, withType); err != nil {
			return fmt.Errorf("%s[%d]: %w", field, i, err)
		}
	}
	return nil
}
