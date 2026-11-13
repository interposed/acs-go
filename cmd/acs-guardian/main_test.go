package main

import (
	"context"
	"testing"

	acs "github.com/interposed/acs-go/pkg/acs"
)

func decide(t *testing.T, d acs.Decider, tc acs.ToolCallRequest) acs.Verdict {
	t.Helper()
	v, err := d.DecideToolCall(context.Background(), &acs.Request{}, tc)
	if err != nil {
		t.Fatalf("decide: %v", err)
	}
	return v
}

func TestAllowlistAllowsOnlyListedCapabilities(t *testing.T) {
	d := allowlistDecider{allowed: map[string]bool{"filesystem.read": true}}

	if v := decide(t, d, acs.ToolCallRequest{Capability: "filesystem.read"}); v.Decision != acs.DecisionAllow {
		t.Fatalf("listed capability: got %s, want allow", v.Decision)
	}
	v := decide(t, d, acs.ToolCallRequest{Capability: "process.execute"})
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("unlisted capability: got %s, want deny", v.Decision)
	}
	if v.Reasoning == "" {
		t.Fatal("deny carries no reasoning; the ACS schema requires one on any non-allow")
	}
}

func TestUndeclaredCapabilityIsDeniedNotInferred(t *testing.T) {
	d := allowlistDecider{allowed: map[string]bool{"process.execute": true}}
	v := decide(t, d, acs.ToolCallRequest{Tool: acs.Tool{Name: "bash"}, RawCommand: "ls"})
	if v.Decision != acs.DecisionDeny {
		t.Fatalf("no declared capability: got %s, want deny", v.Decision)
	}
	if v.Reasoning == "" {
		t.Fatal("deny carries no reasoning")
	}
}

func TestEmptyAllowlistDeniesEverything(t *testing.T) {
	d := allowlistDecider{allowed: map[string]bool{}}
	if v := decide(t, d, acs.ToolCallRequest{Capability: "network.egress"}); v.Decision != acs.DecisionDeny {
		t.Fatalf("empty allowlist: got %s, want deny", v.Decision)
	}
}
