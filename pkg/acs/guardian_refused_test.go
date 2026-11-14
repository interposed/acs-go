package acs

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestEveryPreDispatchRefusalFiresOnRefused pins the run-6 and run-7 fixes:
// every ServeHTTP refusal arm - version, unknown-method, non-POST, and a
// body read error - is recorded through OnRefused like the size, parse, and
// signature refusals. The claim is deliberately total; run-7 found the two
// arms that previously returned before the seam.
func TestEveryPreDispatchRefusalFiresOnRefused(t *testing.T) {
	var reasons []string
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	g.OnRefused = func(env *Request, reason string) { reasons = append(reasons, reason) }

	postBody(t, g, `{"jsonrpc":"1.0","method":"steps/toolCallRequest","id":1,"params":{}}`)
	postBody(t, g, `{"jsonrpc":"2.0","method":"steps/imagined","id":2,"params":{}}`)

	if len(reasons) != 2 {
		t.Fatalf("OnRefused calls = %d (%v), want 2", len(reasons), reasons)
	}
	if !strings.Contains(reasons[0], "version") || !strings.Contains(reasons[1], "method not implemented") {
		t.Fatalf("reasons = %v", reasons)
	}
}

// errBody is a request body whose read always fails mid-stream.
type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errReadBoom }
func (errBody) Close() error             { return nil }

var errReadBoom = errors.New("boom")

// TestNonPostAndBodyReadErrorFireOnRefused pins the run-7 fix directly.
func TestNonPostAndBodyReadErrorFireOnRefused(t *testing.T) {
	var reasons []string
	g := New(verdictDecider{Verdict{Decision: DecisionAllow}})
	g.OnRefused = func(env *Request, reason string) { reasons = append(reasons, reason) }

	get := httptest.NewRequest(http.MethodGet, "/acs", nil)
	g.ServeHTTP(httptest.NewRecorder(), get)

	post := httptest.NewRequest(http.MethodPost, "/acs", errBody{})
	g.ServeHTTP(httptest.NewRecorder(), post)

	if len(reasons) != 2 || !strings.Contains(reasons[0], "non-POST") || !strings.Contains(reasons[1], "read error") {
		t.Fatalf("reasons = %v, want non-POST then body read error", reasons)
	}
}
