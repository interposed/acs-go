// Command acs-guardian is a reference OWASP ACS Guardian: it serves the ACS
// wire with a static capability allowlist and denies everything else. It is
// backend-neutral on purpose - no policy engine, no identity resolver - so it
// doubles as a conformance target for Observed Agent shims and as the smallest
// honest example of a fail-closed guardian built on this module.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	acs "github.com/interposed/acs-go/pkg/acs"
)

// loadPublicKey parses a PEM PKIX public key of a type the ACS algorithm enum
// covers: *ecdsa.PublicKey (ECDSA-P256) or *rsa.PublicKey (RSA-PSS-SHA256).
func loadPublicKey(pemBytes []byte) (crypto.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, *mldsa.PublicKey:
		return pub, nil
	}
	return nil, fmt.Errorf("no ACS signature algorithm for a %T public key", pub)
}

// allowlistDecider allows a tool call only when it declares a capability on the
// allowlist. An undeclared capability is denied, not inferred: a reference
// guardian has no business guessing what a tool does.
type allowlistDecider struct {
	allowed map[string]bool
}

func (d allowlistDecider) DecideToolCall(_ context.Context, _ *acs.Request, tc acs.ToolCallRequest) (acs.Verdict, error) {
	if tc.Capability == "" {
		return acs.Verdict{
			Decision:    acs.DecisionDeny,
			Reasoning:   fmt.Sprintf("tool %q declares no capability; this guardian only allows declared capabilities", tc.Tool.Name),
			ReasonCodes: []string{"capability.undeclared"},
		}, nil
	}
	if d.allowed[tc.Capability] {
		return acs.Verdict{Decision: acs.DecisionAllow}, nil
	}
	return acs.Verdict{
		Decision:    acs.DecisionDeny,
		Reasoning:   fmt.Sprintf("capability %q is not on the allowlist", tc.Capability),
		ReasonCodes: []string{"capability.not_allowed"},
	}, nil
}

// loggingDecider wraps a Decider and writes one JSON line per decision to out.
type loggingDecider struct {
	inner acs.Decider
	out   *json.Encoder
}

func (l loggingDecider) DecideToolCall(ctx context.Context, env *acs.Request, tc acs.ToolCallRequest) (acs.Verdict, error) {
	v, err := l.inner.DecideToolCall(ctx, env, tc)
	rec := map[string]any{
		"time":       time.Now().UTC().Format(time.RFC3339),
		"request_id": env.Params.RequestID,
		"agent_id":   env.Params.Metadata.AgentID,
		"tool":       tc.Tool.Name,
		"capability": tc.Capability,
	}
	if err != nil {
		rec["decision"] = string(acs.DecisionDeny)
		rec["error"] = err.Error()
	} else {
		rec["decision"] = string(v.Decision)
		if v.Reasoning != "" {
			rec["reasoning"] = v.Reasoning
		}
	}
	_ = l.out.Encode(rec)
	return v, err
}

func main() {
	fs := flag.NewFlagSet("acs-guardian", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8787", "listen address")
	allow := fs.String("allow", "", "comma-separated capabilities to allow (everything else is denied)")
	hmacKeyID := fs.String("hmac-key-id", "", "key_id for envelope HMAC verification (with --hmac-secret-file)")
	hmacSecretFile := fs.String("hmac-secret-file", "", "file holding the shared secret for envelope HMAC verification")
	sigKeyID := fs.String("sig-pubkey-id", "", "key_id for asymmetric envelope verification (with --sig-pubkey-file)")
	sigPubFile := fs.String("sig-pubkey-file", "", "PEM PKIX public key (P-256 ECDSA, RSA, or ML-DSA) for envelope verification")
	requireSignature := fs.Bool("require-signature", false, "refuse any envelope without a valid signature")
	_ = fs.Parse(os.Args[1:])

	allowed := map[string]bool{}
	for _, c := range strings.Split(*allow, ",") {
		if c = strings.TrimSpace(c); c != "" {
			allowed[c] = true
		}
	}

	g := acs.New(loggingDecider{inner: allowlistDecider{allowed: allowed}, out: json.NewEncoder(os.Stdout)})
	g.IdentityScheme = "" // this reference guardian verifies no identity and says so

	if (*hmacKeyID == "") != (*hmacSecretFile == "") {
		fmt.Fprintln(os.Stderr, "acs-guardian: --hmac-key-id and --hmac-secret-file go together")
		os.Exit(2)
	}
	if *hmacKeyID != "" {
		secret, err := os.ReadFile(*hmacSecretFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "acs-guardian: read hmac secret: %v\n", err)
			os.Exit(2)
		}
		g.HMACKeys = acs.HMACKeys{*hmacKeyID: secret}
	}
	if (*sigKeyID == "") != (*sigPubFile == "") {
		fmt.Fprintln(os.Stderr, "acs-guardian: --sig-pubkey-id and --sig-pubkey-file go together")
		os.Exit(2)
	}
	if *sigKeyID != "" {
		pemBytes, err := os.ReadFile(*sigPubFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "acs-guardian: read public key: %v\n", err)
			os.Exit(2)
		}
		pub, err := loadPublicKey(pemBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "acs-guardian: %v\n", err)
			os.Exit(2)
		}
		g.PublicKeys = acs.VerificationKeys{*sigKeyID: pub}
	}
	if *requireSignature {
		if g.HMACKeys == nil && g.PublicKeys == nil {
			fmt.Fprintln(os.Stderr, "acs-guardian: --require-signature needs a verification key (--hmac-* or --sig-pubkey-*)")
			os.Exit(2)
		}
		g.RequireSignature = true
	}

	mux := http.NewServeMux()
	mux.Handle("/acs", g)
	fmt.Fprintf(os.Stderr, "acs-guardian listening at http://%s/acs (allowed: %s)\n", *addr, *allow)
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "acs-guardian: %v\n", err)
		os.Exit(1)
	}
}
