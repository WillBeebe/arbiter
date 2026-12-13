# arbiter

Experimental Go 1.26 library and CLI (`github.com/WillBeebe/arbiter`) for pure, deterministic appeals adjudication over disputed agent task handoffs.

`arbiter` evaluates appeals strictly offline with zero automatic external effects. It binds each case to the contested artifact SHA-256 digest and submitted evidence digests, enforces a fresh independent panel disjoint from the author, original reviewers, and interested parties (by both party ID and Ed25519 public key), verifies operator-pinned Ed25519 vote signatures, enforces one vote per reviewer, applies quorum, deterministic tie-breaking, and expiry rules, preserves all dissenting verdicts and rationales, and integrates with **Nexum v3.3.0 Accord** (`github.com/WillBeebe/nexum/v3/nex`) for verifiable decision bundles and downstream disposition authorization.

## Features

- **Digest-bound appeal cases**: Canonical `case_digest` commits to `handoff_digest`, contested `artifact.sha256`, every submitted `evidence[].sha256`, excluded parties, pinned panel public keys, deadlines, and adjudication rules.
- **Fresh independent panel enforcement**: Rejects any panel member or independent resolver that collides with `excluded.author`, `excluded.original_reviewers`, or `excluded.interested_parties` by case-insensitive ID **or** Ed25519 public key.
- **Pinned Ed25519 ballots & anti-equivocation**: Every vote signs a domain-separated canonical payload bound to `case_digest`, `rationale_digest`, sorted `cited_evidence_ids`, and `cast_at`. Duplicate votes from the same reviewer, late votes, unknown evidence citations, and bad signatures fail closed.
- **Deterministic tie-breaking & expiry**: Supports `deadlock` (fail-safe default), `priority` (`reject_handoff` < `remand_for_rework` < `uphold_handoff`), `fewest_dissents`, and `lexicographic`, plus deterministic expiry when `evaluated_at >= expires_at`.
- **Full dissent & rationale preservation**: Every valid vote's rationale text, SHA-256 rationale digest, cited evidence IDs, and signature are preserved in `DecisionBundle.Votes`, and minority positions against a winning verdict are surfaced in `DecisionBundle.Dissents`.
- **Nexum v3.3.0 Accord integration**: Compiles canonical `nex.AccordSpec` commitments (`BindingDisposition`: `refuse` / `remediate` / `continue`), replays attached `nex.AccordBundle` histories offline via `nex.VerifyAccordBundle`, checks 1-to-1 vote/outcome correspondence, and authorizes winning dispositions via `nex.AuthorizeDispositionFromAccord`.
- **Zero automatic external effects**: Pure computation (`effects_policy: "none"`); produces a signed, independently verifiable `DecisionBundle` JSON without mutating external systems or making network calls.

## Working Commands

All commands run offline from the `arbiter/` module directory (no network, no local `replace` directives).

### 1. Run the Legatus-compatible offline demo

Emits exactly one `agent-report/v1` JSON object on stdout:

```sh
go run ./cmd/arbiter demo
```

### 2. Adjudicate runnable case fixtures

Decided 2-1 appeal with preserved minority dissent and verified Nexum v3.3.0 Accord bundle:

```sh
go run ./cmd/arbiter adjudicate fixtures/disputed-handoff.json
```

Deterministic 2-2 tie deadlock (`unbroken_tie`):

```sh
go run ./cmd/arbiter adjudicate fixtures/deadlocked-tie.json
```

Deterministic expiry (`deadline_expired`) preserving cast vote and rationale:

```sh
go run ./cmd/arbiter adjudicate fixtures/expired-appeal.json
```

Wrap `adjudicate` output in the `agent-report/v1` envelope (`status`: `ok` for decided, `attention` for deadlocked/expired, `error` on rejection):

```sh
go run ./cmd/arbiter adjudicate -report fixtures/disputed-handoff.json
```

### 3. Independently verify a decision bundle offline

Pipe `adjudicate` output directly into `verify` (zero private keys required):

```sh
go run ./cmd/arbiter adjudicate fixtures/disputed-handoff.json | go run ./cmd/arbiter verify -
```

Or save to a file and verify (optionally pinning an independent clerk):

```sh
go run ./cmd/arbiter adjudicate -out /tmp/decision-bundle.json fixtures/disputed-handoff.json
go run ./cmd/arbiter verify /tmp/decision-bundle.json
# Optional strict clerk pin verification:
# go run ./cmd/arbiter verify -require-clerk-sig -clerk-id <id> -clerk-pub <ed25519-hex> <bundle.json>
```

### 4. Run formatting, vet, and tests

```sh
gofmt -l .
go vet ./...
go test -v ./...
```

### Exit Codes

- `0`: Adjudication or verification succeeded.
- `1`: Input, validation, panel independence, signature, Accord replay, or tamper-check failure.
- `2`: CLI usage or flag error.

## Library Usage

```go
import "github.com/WillBeebe/arbiter"

bundle, err := arbiter.Adjudicate(input)
if err != nil {
    // Rejects excluded-party conflicts, invalid digests, bad signatures,
    // duplicate votes, late votes, unknown evidence, or mismatched Accord proofs.
}

if err := arbiter.VerifyBundle(bundle); err != nil {
    // Offline independent verification with zero private keys.
}
```

Helpers for callers constructing signed votes, Nexum Accords, and clerk-sealed bundles:

- `arbiter.CaseDigest(c)`
- `arbiter.SignVote(priv, vote)` / `arbiter.VerifyVoteSignature(pub, vote)`
- `arbiter.BuildAccordSpec(c)` / `arbiter.BuildSignedAccordBundle(c, votes, evaluatedAt, panelKeys, resolverPriv)` (public-ballot Ed25519-only helper; uses an unexported non-confidential X25519 placeholder)
- `arbiter.BuildSignedAccordBundleWithIdentities(c, votes, evaluatedAt, panelIdentities, resolverIdentity)` (for independently generated `nex.Identity` keypairs with pinned `EncryptionKey`)
- `arbiter.SignDecisionBundle(bundle, clerkID, clerkPriv)` / `arbiter.VerifyBundleWithOptions(bundle, opts)` (binds clerk ID, clerk public key, and bundle digest; supports operator-pinned independent clerks)

## Current Limits (Experimental Milestone 1)

- **No cryptographic verification of upstream handoff blobs**: `arbiter` binds to the SHA-256 digests of the contested handoff, artifact, and submitted evidence items, but does not fetch or hash external files itself and does not yet verify upstream `nex.TaskHandoff` / `nex.ProtocolBundle` envelopes inside `EvidenceSlot` attestations.
- **Public ballots only**: Uses `nex.BallotPrivacyPublic`. Sealed Paillier ballots (`nex.BallotPrivacySealedPaillier`) and threshold decryption are not wired into `arbiter` yet.
- **Static operator-pinned keys**: Panel and excluded-party public keys must be pinned in the input JSON; `arbiter` does not perform key discovery, revocation checks, or Sybil detection beyond ID/key disjointness.
- **Single-shot pure evaluation**: `adjudicate` evaluates a completed appeal snapshot; it does not manage interactive multi-round vote collection, durable storage (`nex.AccordStore`), or network transport.
- **No external effect execution**: By design, `arbiter` never executes remediation, rollback, payout, or task re-queuing actions; downstream orchestrators must explicitly verify the `DecisionBundle` before acting.

## Integration Roadmap (Nexum / Comlink / Nectere)

1. **Nexum (`github.com/WillBeebe/nexum/v3`)**:
   - Attach verified upstream `nex.TaskHandoff` and `nex.ProtocolBundle` proofs directly into `nex.AccordSpec.Evidence` slots with `OptionGuard` predicates rather than digest-only evidence references.
   - Support optional `nex.BallotPrivacySealedPaillier` (and threshold Paillier tallying) for blind appeals panels where reviewers should not see peer votes before resolution.
   - Persist live multi-step appeal sessions in encrypted `nex.AccordStore` checkpoints.
2. **Comlink (Cross-Host Federation)**:
   - Collect signed panel votes and sequential `nex.AccordCommand` events asynchronously across federated hosts over Comlink without centralizing reviewer private keys.
   - Exchange signed `DecisionBundle` receipts across host boundaries for cross-org dispute resolution.
3. **Nectere (Multi-Agent Swarm Runtime)**:
   - Wire disputed Nectere task handoffs (`nex_work_report` / `nex_witness_review` escalations) to spawn a fresh appeals panel automatically excluding the worker, original witnesses, and task sponsor.
   - Feed `arbiter` `DecisionBundle` disposition commitments (`continue` / `remediate` / `refuse`) into Nectere task state transitions only after explicit coordinator/policy verification.
   - Emit `agent-report/v1` summaries into `legatus` for operator audit dashboards.

## Ecosystem

Run `go run ./cmd/arbiter demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Nexum ecosystem roadmap](https://github.com/WillBeebe/nexum/blob/main/docs/ECOSYSTEM_ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink-client), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).
