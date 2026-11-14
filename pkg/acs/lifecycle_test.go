package acs

import (
	"context"
	"strings"
	"testing"
)

// TestLifecycleHooksValidPayloadsAreObservedAllows pins that every lifecycle
// hook is served (never method-not-found) and answers an explicit observed
// allow when the backend does not gate it.
func TestLifecycleHooksValidPayloadsAreObservedAllows(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	valid := map[string]string{
		MethodSessionStart:  `{"policy_mode": "strict", "user_identity": {"user_id": "u1"}}`,
		MethodSessionEnd:    `{"reason": "completed", "final_chain_hash": "abc"}`,
		MethodTurnStart:     `{"turn_id": "t1", "triggered_by": "user_message"}`,
		MethodTurnEnd:       `{"turn_id": "t1", "outcome": "completed", "step_count": 4, "summary": {"value": "did things", "provenance": {"provenance_id": "p1", "origin": "agent_generated"}}}`,
		MethodPreCompact:    `{"entries_to_compact": ["s1", "s2"], "triggered_by": "size_threshold"}`,
		MethodPostCompact:   `{"summary": {"value": "folded", "provenance": {"provenance_id": "p2", "origin": "agent_generated", "derived_from": ["p1"]}}, "entries_compacted": ["s1", "s2"], "pre_compact_chain_hash": "h1", "post_compact_chain_hash": "h2"}`,
		MethodSubagentStart: `{"subagent_session_id": "sub1", "parent_session_id": "s", "parent_step_id": "st9", "intent_derivation": "inherit_subset"}`,
		MethodSubagentStop:  `{"subagent_session_id": "sub1", "outcome": "completed"}`,
		MethodSkillRegister: `{"skill_id": "sk1", "declared_capabilities": [], "definition": {"ref": "file:///skills/x", "digest": {"algorithm": "sha-256", "value": "aa"}, "body": "do the thing"}}`,
		MethodSkillLoad:     `{"skill_id": "sk1", "load_trigger": "agent_decision", "load_path": [{"skill_id": "sk1"}], "digest": {"algorithm": "sha-256", "value": "aa"}}`,
		MethodSkillUnload:   `{"skill_id": "sk1", "reason": "explicit_unload"}`,
	}
	for method, payload := range valid {
		res := postMethod(t, g, method, payload)
		if res.Decision != DecisionAllow {
			t.Errorf("%s: got %s (%s), want allow", method, res.Decision, res.Reasoning)
		}
		if !strings.Contains(res.Reasoning, "observed") {
			t.Errorf("%s: reasoning should say observed-not-gated: %q", method, res.Reasoning)
		}
	}
}

// TestLifecycleHookSchemaViolationsAreFailClosedDenies pins the required
// fields and enums per hook: each malformed payload is a deny.
func TestLifecycleHookSchemaViolationsAreFailClosedDenies(t *testing.T) {
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	invalid := map[string][2]string{
		"sessionStart bad mode":        {MethodSessionStart, `{"policy_mode": "vibes"}`},
		"sessionEnd missing reason":    {MethodSessionEnd, `{}`},
		"sessionEnd bad reason":        {MethodSessionEnd, `{"reason": "bored"}`},
		"turnStart missing id":         {MethodTurnStart, `{"triggered_by": "user_message"}`},
		"turnStart bad trigger":        {MethodTurnStart, `{"turn_id": "t", "triggered_by": "fate"}`},
		"turnEnd bad outcome":          {MethodTurnEnd, `{"turn_id": "t", "outcome": "shrug"}`},
		"turnEnd summary no prov":      {MethodTurnEnd, `{"turn_id": "t", "outcome": "completed", "summary": {"value": "x"}}`},
		"preCompact empty entries":     {MethodPreCompact, `{"entries_to_compact": [], "triggered_by": "manual"}`},
		"postCompact missing hashes":   {MethodPostCompact, `{"summary": {"value": "x", "provenance": {"provenance_id": "p", "origin": "agent_generated"}}, "entries_compacted": ["a"]}`},
		"subagentStart bad derivation": {MethodSubagentStart, `{"subagent_session_id": "a", "parent_session_id": "b", "parent_step_id": "c", "intent_derivation": "osmosis"}`},
		"subagentStop bad outcome":     {MethodSubagentStop, `{"subagent_session_id": "a", "outcome": "vanished"}`},
		"skillRegister no caps":        {MethodSkillRegister, `{"skill_id": "sk", "definition": {"digest": {"algorithm": "sha-256", "value": "aa"}}}`},
		"skillRegister bad digest alg": {MethodSkillRegister, `{"skill_id": "sk", "declared_capabilities": [], "definition": {"digest": {"algorithm": "md5", "value": "aa"}}}`},
		"skillLoad empty path":         {MethodSkillLoad, `{"skill_id": "sk", "load_trigger": "user", "load_path": [], "digest": {"algorithm": "sha-256", "value": "aa"}}`},
		"skillLoad pathless entry":     {MethodSkillLoad, `{"skill_id": "sk", "load_trigger": "user", "load_path": [{}], "digest": {"algorithm": "sha-256", "value": "aa"}}`},
		"skillUnload bad reason":       {MethodSkillUnload, `{"skill_id": "sk", "reason": "entropy"}`},
	}
	for name, mc := range invalid {
		if res := postMethod(t, g, mc[0], mc[1]); res.Decision != DecisionDeny {
			t.Errorf("%s: got %s, want deny", name, res.Decision)
		}
	}
}

// TestLifecycleHooksRouteToHookDecider pins that a backend can gate the
// lifecycle: a HookDecider's deny on a skill load outside its containment
// set reaches the wire as a deny.
func TestLifecycleHooksRouteToHookDecider(t *testing.T) {
	g := New(hookDenier{})
	res := postMethod(t, g, MethodSkillLoad,
		`{"skill_id": "sk9", "load_trigger": "skill_composition", "load_path": [{"skill_id": "sk1"}, {"skill_id": "sk9"}], "digest": {"algorithm": "sha-256", "value": "aa"}}`)
	if res.Decision != DecisionDeny || !strings.Contains(res.Reasoning, "containment") {
		t.Fatalf("got %s (%s), want the backend's containment deny", res.Decision, res.Reasoning)
	}
}

// hookDenier is a backend that denies every hook, standing in for containment
// policy.
type hookDenier struct{ verdictDecider }

func (hookDenier) DecideHook(_ context.Context, env *Request) (Verdict, error) {
	return Verdict{Decision: DecisionDeny, Reasoning: "skill load outside the containment set: " + env.Method}, nil
}
