# acs-go

A Go implementation of the [OWASP Agent Control Standard](https://agentcontrolstandard.org/)
(ACS) wire contract, as a Guardian: it decodes the ACS request envelope, routes
each hook to a pluggable `Decider`, and returns an ACS disposition
(`allow` / `deny` / `modify` / `ask` / `defer`).

Grounded in the published v0.1.0 schemas (request and response envelopes and
the `steps/*` hook payloads). Standard library only.

An independent implementation: not affiliated with or endorsed by OWASP. The
standard itself lives at
[GenAI-Security-Project/agent-control-standard](https://github.com/GenAI-Security-Project/agent-control-standard).

## Install

Requires Go 1.27 (for `crypto/mldsa`). No dependencies outside the standard
library.

```sh
go get github.com/interposed/acs-go
```

## Quick start

Run the reference guardian, which allows two capabilities and denies everything
else:

```sh
go run github.com/interposed/acs-go/cmd/acs-guardian@latest \
  --addr 127.0.0.1:8787 --allow fs.read,net.fetch
```

It prints one JSON line per decision. Add `--require-signature` with
`--hmac-key-id` and `--hmac-secret-file` (or `--sig-pubkey-id` and
`--sig-pubkey-file`) to refuse unsigned envelopes; `acs-sign` signs an envelope
from stdin for a client that needs one.

To put your own policy behind the wire, implement `Decider` (see [Use](#use)).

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
  `steps/memoryStore` - and the lifecycle slice - `steps/sessionStart`,
  `steps/sessionEnd`, `steps/turnStart`, `steps/turnEnd`, `steps/preCompact`,
  `steps/postCompact`, `steps/subagentStart`, `steps/subagentStop`,
  `steps/skillRegister`, `steps/skillLoad`, `steps/skillUnload` - are
  schema-validated (malformed is a fail-closed deny, enums and required
  objects included: a post-compaction summary must carry its deterministic
  provenance, a skill load its digest and cascade path) and routed to your
  backend when it implements the optional `HookDecider`, so a backend can
  deny a subagent spawn or a skill load outside its containment set;
  otherwise they are answered with an explicit observed-not-gated allow, never
  a method-not-found. `handshake/hello` answers capability negotiation;
  `system/ping` answers liveness.
- **All five dispositions.** `allow`, `deny`, and `ask` as before; a `modify`
  verdict carries the schema's `modifications` object (a wholesale
  `modified_content`, or structured `redactions` / `parameter_overrides`,
  never both) and a `defer` verdict carries `defer_details` (reason,
  resolution method, timeout, and the timeout decision, deny by default). A
  verdict claiming `modify` or `defer` without a valid object is answered as a
  fail-closed deny rather than put on the wire invalid.
- **The AgBOM hooks (Inspect pillar wire).** `agbom/snapshot` and
  `agbom/changed` are served with full schema validation - the document, every
  component against the per-type required-field table, the diff's oneOf, and
  the RECOMMENDED `agbom_hash` verified over the received bytes (SHA-256 of
  the JCS canonicalization with the hash field removed, the same canonicalizer
  the envelope signatures use). A malformed inventory is a fail-closed deny; a
  valid one routes to your backend when it implements `InventoryDecider` (a
  guardian MAY refuse a banned component graph or a mid-session hot-swap) and
  is otherwise answered with an explicit observed allow.
- **The normative Trace mappings (ACS -> OCSF 1.9.0, ACS -> OTel).** The
  published `trace/ocsf-mapping.json` and `trace/otel-mapping.json` tables are
  carried verbatim: per-step class UIDs (`steps/toolCallRequest` is 1007
  Process Activity), decision events as Detection Findings (2004) with the
  security_control profile, the severity / action / disposition / is_alert
  tables, allow as quiet Application Lifecycle (6002), the
  `<session_id>:<request_id>` correlation uid, and the OTel span names
  (`gen_ai.tool.call`, ...) with the `acs.decision` span event and its
  parallel policy arrays. `Guardian.Trace` streams the OCSF step + decision
  events as JSON lines for every decided step; a write failure never changes
  a verdict.
- **The protocol extensions: MCP and A2A.** A wrapped MCP message rides
  verbatim under `protocols/MCP/<method>` and an A2A message under its own
  A2A method with a payload plus from/to agent cards, per the published
  extension documents. The wrapped message's own method must match what the
  outer envelope claims to wrap (a mismatch is a bypass attempt, denied).
  Both are enforcement surfaces: they route to the optional
  `ProtocolDecider`, and a guardian without one denies them fail-closed -
  never a silent allow while traffic flows. One honesty note, recorded in
  the source like the signature-encoding caveats: the extension documents
  show request wrappings that do not follow the normative request envelope
  and a `modifiedRequest` field the modifications schema does not define;
  this implementation accepts the documented wrapping and answers with the
  normative result envelope, pending reconciliation upstream.
- **Inspect serializations.** `RenderCycloneDX`, `RenderSPDX`, and
  `RenderSWID` derive CycloneDX 1.6 JSON, SPDX 3.0 JSON-LD, and SWID XML
  from the canonical AgBOM per the published format mapping - the type
  tables verbatim (a model is a `machine-learning-model` / `spdx:AIPackage`,
  an agent_capability is a composition, a skill carries its whole-artifact
  digest as a hash) - and the handshake advertises
  `agbom_serializations_supported` for all three.
- **The ACS-Provenance strict variants.** With `RequireProvenance`, the seven
  content hooks demand that every data-bearing member carries its own valid
  provenance (the `hooks/*.acs-provenance.json` variants); unlabeled data is
  a fail-closed deny, because deciding on data the deployment promised to
  label - and did not - is the laundering the profile exists to prevent.
  Off, the base ACS-Core schemas apply.
- **Fail-closed by default, and only.** A `Decider` error, a malformed payload,
  or a missing `Decider` is a `deny` on the enforcement gate. A method this
  guardian does not implement returns a JSON-RPC "method not found" rather than
  a silent allow, so a fail-closed client denies on it.
- **Backend-neutral.** The package carries the wire and the mapping only. Policy,
  identity verification, and consent arrive through the `Decider` you implement;
  any policy engine can sit behind it.
- **Envelope signatures: 8 of the schema's 10 algorithms.** HMAC-SHA256 (the
  ACS-Core baseline), the classical ACS-Crypto pair (ECDSA-P256,
  RSA-PSS-SHA256), the three ML-DSA parameter sets (ML-DSA-44/65/87 via Go
  1.27's `crypto/mldsa`, FIPS 204), and both hybrids (ML-DSA-65+ECDSA-P256,
  ML-DSA-65+RSA-PSS-SHA256, in the schema's length-prefixed composite
  encoding, both halves required to verify) - all over the RFC 8785 (JCS)
  canonicalization of the envelope with the signature removed, verified
  against the raw bytes as received. A present-but-invalid signature is
  refused even when signatures are optional; `RequireSignature` refuses
  unsigned envelopes; a signature naming an SLH-DSA algorithm is refused with
  an error that names it, never skipped. One deliberate subset:
  canonicalization refuses non-integer JSON numbers rather than risking an
  incorrect ES6 float serialization, which would be a silent signature bypass.
  `SignRequest` (HMAC), `SignRequestWith` (single asymmetric key), and
  `SignRequestHybrid` (ML-DSA-65 + classical) are the client half. The schema
  fixes the algorithm names, value encoding, and hybrid composite but not the
  single-signature byte encodings; this implementation uses the conventional
  ones (ASN.1 DER for ECDSA, PSS salt length = hash length, pure ML-DSA with
  an empty context over the signing input) and says so, pending the
  specification prose.

## What it does not do yet

Honesty about coverage, in the spirit of the ACS reference implementation's own
gap list: the two SLH-DSA signature algorithms (the Go standard library has no
FIPS 205 implementation yet, and this module stays stdlib-only, verified
against Go 1.27), and the protocol wrappings await upstream reconciliation
with the normative envelopes (see the note above). The handshake advertises
only what is real.

Requires Go 1.27 (for `crypto/mldsa`). Still standard library only.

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

## Licence

Apache License 2.0, see [LICENSE](LICENSE). The wire types and the mapping
tables are derived from the Agent Control Standard's published schemas;
attribution and the upstream notices are in [NOTICE](NOTICE).
