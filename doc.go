// Package arbiter implements a pure, deterministic appeals adjudication engine
// for disputed agent task handoffs.
//
// An appeal binds cryptographically to a contested artifact SHA-256 digest,
// submitted evidence digests, and an explicit set of excluded parties (author,
// original reviewers, and interested parties). Fresh independent panel members
// cast pinned Ed25519-signed votes within a bounded time window. The engine
// enforces panel independence by both party ID and public key, one vote per
// reviewer, participation quorum, deterministic tie-breaking and expiry, and
// full preservation of dissenting verdicts and rationales.
//
// Arbiter integrates with Nexum v3.3.0 Accord (github.com/WillBeebe/nexum/v3/nex)
// to compile deterministic AccordSpec commitments, construct and replay signed
// AccordBundles offline, and authorize downstream policy dispositions without
// triggering automatic external effects.
package arbiter
