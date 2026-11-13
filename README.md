# acs-go

A Go implementation of the [OWASP Agent Control Standard](https://agentcontrolstandard.org/)
(ACS) wire contract, as a Guardian: it decodes the ACS request envelope, routes
each hook to a pluggable `Decider`, and returns an ACS disposition
(`allow` / `deny` / `modify` / `ask` / `defer`).

Grounded in the published v0.1.0 schemas (request and response envelopes and
the `steps/*` hook payloads). Standard library only.

## Layout

- `pkg/acs` - the library: envelope types, the Guardian (`http.Handler`), JCS +
  HMAC envelope signatures.
- `cmd/acs-guardian` - a reference Guardian: a static capability allowlist,
  deny by default, one JSON line per decision. A conformance target for shims
  and the smallest example of a fail-closed guardian.
- `cmd/acs-sign` - signs an envelope from stdin (HMAC-SHA256 baseline), so any
  client can drive a signature-requiring guardian.

## What it does

- **ACS-Core (Instrument baseline), the whole published hook catalog.** The
  primary enforcement gate, `steps/toolCallRequest`, is evaluated through your
  `Decider`. The observational hooks - `steps/toolCallResult`,
  `steps/agentTrigger`, `steps/userMessage`, `steps/agentResponse`,
  `steps/memoryContextRetrieval`, `steps/knowledgeRetrieval`,
  `steps/memoryStore` - are schema-validated (malformed is a fail-closed deny)
  and routed to your backend when it implements the optional `HookDecider`;
  otherwise they are answered with an explicit observed-not-gated allow, never
  a method-not-found. `handshake/hello` answers capability negotiation;
  `system/ping` answers liveness.
- **Fail-closed by default, and only.** A `Decider` error, a malformed payload,
  or a missing `Decider` is a `deny` on the enforcement gate. A method this
  guardian does not implement returns a JSON-RPC "method not found" rather than
  a silent allow, so a fail-closed client denies on it.
- **Backend-neutral.** The package carries the wire and the mapping only. Policy,
  identity verification, and consent arrive through the `Decider` you implement;
  any policy engine can sit behind it.
- **Envelope signatures (ACS-Core baseline).** HMAC-SHA256 over the RFC 8785
  (JCS) canonicalization of the envelope with the signature removed, verified
  against the raw bytes as received. A present-but-invalid signature is refused
  even when signatures are optional; `RequireSignature` refuses unsigned
  envelopes. One deliberate subset: canonicalization refuses non-integer JSON
  numbers rather than risking an incorrect ES6 float serialization, which would
  be a silent signature bypass. `SignRequest` is the client half.

## What it does not do yet

Honesty about coverage, in the spirit of the ACS reference implementation's own
gap list: `protocols/MCP` and the A2A hooks (no published ACS payload schema in
v0.1.0 to build against - deliberately not guessed at), the `modify` and `defer` dispositions, the
asymmetric and post-quantum signature algorithms (the ACS-Crypto profile:
ECDSA, RSA-PSS, ML-DSA, SLH-DSA and hybrids), and the Trace / Inspect /
Provenance profiles are not implemented. The handshake advertises only what is
real.

## Use

```go
import acs "github.com/interposed/acs-go/pkg/acs"

g := acs.New(myDecider) // implements acs.Decider (and optionally acs.HookDecider)
http.Handle("/acs", g)
```

In the interposed stack, the `Decider` is backed by the interposed decision core
(policy, verified agent identity, human consent), with a kernel BPF-LSM floor
beneath the cooperative hooks. That wiring lives in the stack, not here.

## Status

Early. Built against ACS v0.1.0 while the specification is actively evolving;
expect the wire types to track the published schemas.
