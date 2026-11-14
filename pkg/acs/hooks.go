package acs

// The rest of the ACS v0.1.0 Instrument hook catalog, beyond the two tool-call
// hooks in envelope.go. Shapes are grounded in the published payload schemas
// (GenAI-Security-Project/agent-control-standard, specification/v0.1.0/hooks/:
// agent-trigger.json, user-message.json, agent-response.json,
// memory-context-retrieval.json, knowledge-retrieval.json, memory-store.json).
// Method names follow the schema titles ("steps/userMessage payload", ...).
// Provenance references (ACS-Provenance profile) are omitted in this base
// slice, as they are on the tool-call payloads.
//
// protocols/MCP and the A2A hooks have no published ACS payload schema as of
// v0.1.0 (the aos.owasp.org hooks page describes a different envelope); they
// are deliberately not implemented rather than guessed at.

import (
	"encoding/json"
	"fmt"
)

// Instrument hook methods beyond the tool-call pair.
const (
	MethodAgentTrigger           = "steps/agentTrigger"
	MethodUserMessage            = "steps/userMessage"
	MethodAgentResponse          = "steps/agentResponse"
	MethodMemoryContextRetrieval = "steps/memoryContextRetrieval"
	MethodKnowledgeRetrieval     = "steps/knowledgeRetrieval"
	MethodMemoryStore            = "steps/memoryStore"
)

// AgentTrigger is the steps/agentTrigger payload: fired when an external event
// (a user message, a schedule, an inbound A2A call) activates the agent.
type AgentTrigger struct {
	TriggerType   string          `json:"trigger_type"` // user_message|scheduled|external_event|a2a_inbound|system
	TriggerSource json.RawMessage `json:"trigger_source,omitempty"`
	Intent        *TriggerIntent  `json:"intent,omitempty"`
}

// TriggerIntent is the optional parsed intent attached to a trigger (the IBAC
// input). parser_provenance is required by the schema when parsed is present;
// it belongs to the Provenance profile and is omitted here.
type TriggerIntent struct {
	Raw       string         `json:"raw,omitempty"`
	Parsed    []ParsedIntent `json:"parsed,omitempty"`
	ScopeMode string         `json:"scope_mode,omitempty"` // strict|moderate|permissive
}

// ParsedIntent is one parsed intent triple.
type ParsedIntent struct {
	Tool      string `json:"tool,omitempty"`
	Operation string `json:"operation,omitempty"`
	Resource  string `json:"resource,omitempty"`
}

// ContentItem is one piece of message content (user message or agent response).
type ContentItem struct {
	Type  string          `json:"type"` // text|image|audio|file
	Value json.RawMessage `json:"value"`
}

// UserMessagePayload is the steps/userMessage payload: a user prompt before it
// reaches the agent.
type UserMessagePayload struct {
	Content []ContentItem `json:"content"`
}

// AgentResponsePayload is the steps/agentResponse payload: an agent response
// before it reaches the user.
type AgentResponsePayload struct {
	Content   []ContentItem `json:"content"`
	Reasoning string        `json:"reasoning,omitempty"`
}

// MemoryStoreRef names the memory store a memory hook touched.
type MemoryStoreRef struct {
	Name  string `json:"name,omitempty"`
	Scope string `json:"scope,omitempty"` // session|user|tenant|global
}

// MemoryResult is one record returned by a memory retrieval.
type MemoryResult struct {
	MemoryID string          `json:"memory_id,omitempty"`
	Value    json.RawMessage `json:"value"`
	StoredAt string          `json:"stored_at,omitempty"`
}

// MemoryQuery is the optional query that drove a memory retrieval.
type MemoryQuery struct {
	Value string `json:"value"`
}

// MemoryContextRetrievalPayload is the steps/memoryContextRetrieval payload:
// memory content retrieved, before it is attached to the context window.
type MemoryContextRetrievalPayload struct {
	Results     []MemoryResult  `json:"results"`
	Query       *MemoryQuery    `json:"query,omitempty"`
	MemoryStore *MemoryStoreRef `json:"memory_store,omitempty"`
}

// KnowledgeQuery is the query of a knowledge retrieval. value is required.
type KnowledgeQuery struct {
	Value string `json:"value"`
}

// KnowledgeResult is one record returned by a knowledge retrieval.
type KnowledgeResult struct {
	Value    json.RawMessage `json:"value"`
	SourceID string          `json:"source_id,omitempty"`
	Score    float64         `json:"score,omitempty"`
}

// KnowledgeSource names the knowledge system queried.
type KnowledgeSource struct {
	Name    string `json:"name,omitempty"`
	Type    string `json:"type,omitempty"` // vector_db|search_index|knowledge_base|web_search|other
	Version string `json:"version,omitempty"`
}

// KnowledgeRetrievalPayload is the steps/knowledgeRetrieval payload: data
// retrieved from a knowledge source, before it reaches the model.
type KnowledgeRetrievalPayload struct {
	Query   KnowledgeQuery    `json:"query"`
	Results []KnowledgeResult `json:"results"`
	Source  *KnowledgeSource  `json:"source,omitempty"`
}

// MemoryContent is the content a memory store writes.
type MemoryContent struct {
	Value json.RawMessage `json:"value"`
}

// MemoryStorePayload is the steps/memoryStore payload: the agent writing to
// memory, before the store is updated.
type MemoryStorePayload struct {
	Content     MemoryContent   `json:"content"`
	MemoryID    string          `json:"memory_id,omitempty"`
	MemoryStore *MemoryStoreRef `json:"memory_store,omitempty"`
	Operation   string          `json:"operation,omitempty"` // create|update|delete
	Metadata    json.RawMessage `json:"metadata,omitempty"`
}

// Hook decodes the request's payload by its method and validates the fields the
// schema requires. The guardian treats any error as a fail-closed deny on that
// hook. ToolCall() stays the dedicated accessor for the enforcement gate.
func (r *Request) Hook() (any, error) {
	switch r.Method {
	case MethodToolCallRequest:
		return r.ToolCall()
	case MethodToolCallResult:
		var p ToolCallResult
		err := json.Unmarshal(r.Params.Payload, &p)
		return p, err
	case MethodAgentTrigger:
		var p AgentTrigger
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.TriggerType == "" {
			return nil, fmt.Errorf("acs: agentTrigger requires trigger_type")
		}
		return p, nil
	case MethodUserMessage:
		var p UserMessagePayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if len(p.Content) == 0 {
			return nil, fmt.Errorf("acs: userMessage requires non-empty content")
		}
		return p, nil
	case MethodAgentResponse:
		var p AgentResponsePayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if len(p.Content) == 0 {
			return nil, fmt.Errorf("acs: agentResponse requires non-empty content")
		}
		return p, nil
	case MethodMemoryContextRetrieval:
		var p MemoryContextRetrievalPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.Results == nil {
			return nil, fmt.Errorf("acs: memoryContextRetrieval requires results")
		}
		return p, nil
	case MethodKnowledgeRetrieval:
		var p KnowledgeRetrievalPayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if p.Query.Value == "" {
			return nil, fmt.Errorf("acs: knowledgeRetrieval requires query.value")
		}
		if p.Results == nil {
			return nil, fmt.Errorf("acs: knowledgeRetrieval requires results")
		}
		return p, nil
	case MethodMemoryStore:
		var p MemoryStorePayload
		if err := json.Unmarshal(r.Params.Payload, &p); err != nil {
			return nil, err
		}
		if len(p.Content.Value) == 0 {
			return nil, fmt.Errorf("acs: memoryStore requires content.value")
		}
		return p, nil
	default:
		if isLifecycleMethod(r.Method) {
			return r.lifecycleHook()
		}
		return nil, fmt.Errorf("acs: no payload decoder for method %q", r.Method)
	}
}
