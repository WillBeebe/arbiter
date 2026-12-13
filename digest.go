package arbiter

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	domainCase           = "arbiter/case/v1"
	domainRationale      = "arbiter/rationale/v1"
	domainVote           = "arbiter/vote/v1"
	domainBundle         = "arbiter/decision-bundle/v1"
	domainClerkBundle    = "arbiter/clerk-bundle/v2"
	domainActionHash     = "arbiter/disposition-action/v1"
	domainLimitsHash     = "arbiter/accord-limits/v1"
	domainResolveReason  = "arbiter/accord-resolve/v1"
	domainExpireReason   = "arbiter/accord-expire/v1"
	domainNexumEncDerive = "arbiter/nexum-enc-pub/v1"
)

// IsValidSHA256Hex reports whether s is a 64-character lowercase hex SHA-256 digest.
func IsValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// DecodeEd25519PublicKey decodes a 64-character hex Ed25519 public key.
func DecodeEd25519PublicKey(hexKey string) (ed25519.PublicKey, error) {
	if len(hexKey) != ed25519.PublicKeySize*2 {
		return nil, fmt.Errorf("%w: expected %d hex chars for ed25519 public key", ErrInvalidCase, ed25519.PublicKeySize*2)
	}
	raw, err := hex.DecodeString(hexKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid hex ed25519 public key", ErrInvalidCase)
	}
	return ed25519.PublicKey(raw), nil
}

// DecodeEd25519Signature decodes a 128-character hex Ed25519 signature.
func DecodeEd25519Signature(hexSig string) ([]byte, error) {
	if len(hexSig) != ed25519.SignatureSize*2 {
		return nil, fmt.Errorf("%w: expected %d hex chars for ed25519 signature", ErrInvalidSignature, ed25519.SignatureSize*2)
	}
	raw, err := hex.DecodeString(hexSig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: invalid hex ed25519 signature", ErrInvalidSignature)
	}
	return raw, nil
}

// derivePublicBallotPlaceholderX25519 derives a deterministic non-confidential
// X25519 placeholder keypair strictly for public-ballot Nexum Accord signing
// when a reviewer supplies only an Ed25519 key. It is intentionally unexported
// and MUST NEVER be used to encrypt or protect confidential messages.
func derivePublicBallotPlaceholderX25519(edPub ed25519.PublicKey) ([]byte, []byte, error) {
	if len(edPub) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("%w: invalid ed25519 public key length", ErrInvalidCase)
	}
	h := sha256.New()
	_, _ = h.Write([]byte(domainNexumEncDerive))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(edPub)
	seed := h.Sum(nil)
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, nil, err
	}
	return priv.Bytes(), priv.PublicKey().Bytes(), nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func domainHashBytes(domain string, data []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func domainHashJSON(domain string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return domainHashBytes(domain, raw), nil
}

// RationaleDigest computes the domain-separated SHA-256 commitment to a
// reviewer's rationale text.
func RationaleDigest(rationale string) string {
	return domainHashBytes(domainRationale, []byte(rationale))
}

// DispositionActionHash computes the domain-separated SHA-256 action hash used
// inside Nexum Accord OptionBinding for a given appeal case and verdict.
func DispositionActionHash(caseID, handoffDigest, artifactDigest string, verdict Verdict) string {
	payload := struct {
		CaseID         string  `json:"case_id"`
		HandoffDigest  string  `json:"handoff_digest"`
		ArtifactDigest string  `json:"artifact_digest"`
		Verdict        Verdict `json:"verdict"`
		Disposition    string  `json:"disposition"`
	}{
		CaseID:         caseID,
		HandoffDigest:  handoffDigest,
		ArtifactDigest: artifactDigest,
		Verdict:        verdict,
		Disposition:    verdict.NexumDisposition(),
	}
	digest, err := domainHashJSON(domainActionHash, payload)
	if err != nil {
		panic(err)
	}
	return digest
}

func validIdentifier(s string) bool {
	if len(s) < 1 || len(s) > 128 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func validText(s string, maxLen int) bool {
	if len(s) < 1 || len(s) > maxLen || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validOptionalText(s string, maxLen int) bool {
	if s == "" {
		return true
	}
	return validText(s, maxLen)
}

func normalizePartyRef(p PartyRef) PartyRef {
	out := p
	out.PublicKey = strings.ToLower(p.PublicKey)
	return out
}

func normalizeReviewer(r Reviewer) Reviewer {
	out := r
	out.PublicKey = strings.ToLower(r.PublicKey)
	out.EncryptionKey = strings.ToLower(r.EncryptionKey)
	out.Weight = r.EffectiveWeight()
	if len(r.Roles) > 0 {
		out.Roles = slices.Clone(r.Roles)
		slices.Sort(out.Roles)
	} else {
		out.Roles = nil
	}
	return out
}

func normalizeRules(r Rules) Rules {
	out := r
	if out.MinWinningVotes == 0 {
		out.MinWinningVotes = 1
	}
	if out.MinWinningWeight == 0 {
		out.MinWinningWeight = out.MinWinningVotes
	}
	if out.TieBreak == "" {
		out.TieBreak = TieBreakDeadlock
	}
	return out
}

func canonicalizeCase(c AppealCase) AppealCase {
	out := c
	out.HandoffDigest = strings.ToLower(c.HandoffDigest)
	out.Artifact.SHA256 = strings.ToLower(c.Artifact.SHA256)
	out.OpenedAt = c.OpenedAt.UTC()
	out.VoteDeadline = c.VoteDeadline.UTC()
	out.ExpiresAt = c.ExpiresAt.UTC()
	out.Rules = normalizeRules(c.Rules)

	out.Excluded.Author = normalizePartyRef(c.Excluded.Author)
	if len(c.Excluded.OriginalReviewers) > 0 {
		out.Excluded.OriginalReviewers = make([]PartyRef, len(c.Excluded.OriginalReviewers))
		for i, p := range c.Excluded.OriginalReviewers {
			out.Excluded.OriginalReviewers[i] = normalizePartyRef(p)
		}
		slices.SortFunc(out.Excluded.OriginalReviewers, comparePartyRef)
	} else {
		out.Excluded.OriginalReviewers = nil
	}
	if len(c.Excluded.InterestedParties) > 0 {
		out.Excluded.InterestedParties = make([]PartyRef, len(c.Excluded.InterestedParties))
		for i, p := range c.Excluded.InterestedParties {
			out.Excluded.InterestedParties[i] = normalizePartyRef(p)
		}
		slices.SortFunc(out.Excluded.InterestedParties, comparePartyRef)
	} else {
		out.Excluded.InterestedParties = nil
	}

	if len(c.Evidence) > 0 {
		out.Evidence = make([]EvidenceItem, len(c.Evidence))
		for i, ev := range c.Evidence {
			ev.SHA256 = strings.ToLower(ev.SHA256)
			out.Evidence[i] = ev
		}
		slices.SortFunc(out.Evidence, func(a, b EvidenceItem) int {
			return strings.Compare(a.ID, b.ID)
		})
	} else {
		out.Evidence = nil
	}

	if len(c.Panel) > 0 {
		out.Panel = make([]Reviewer, len(c.Panel))
		for i, r := range c.Panel {
			out.Panel[i] = normalizeReviewer(r)
		}
		slices.SortFunc(out.Panel, func(a, b Reviewer) int {
			return strings.Compare(a.ID, b.ID)
		})
	} else {
		out.Panel = nil
	}

	if c.Resolver != nil {
		res := normalizeReviewer(*c.Resolver)
		out.Resolver = &res
	}

	return out
}

func comparePartyRef(a, b PartyRef) int {
	if c := strings.Compare(a.ID, b.ID); c != 0 {
		return c
	}
	if c := strings.Compare(a.PublicKey, b.PublicKey); c != 0 {
		return c
	}
	return strings.Compare(a.Role, b.Role)
}

// CaseDigest computes the canonical domain-separated SHA-256 digest binding
// the appeal case, contested artifact digest, submitted evidence digests,
// excluded parties, pinned panel keys, deadlines, and adjudication rules.
func CaseDigest(c AppealCase) (string, error) {
	if err := ValidateCase(c); err != nil {
		return "", err
	}
	canon := canonicalizeCase(c)
	return domainHashJSON(domainCase, canon)
}

type voteSigningPayload struct {
	Domain           string   `json:"domain"`
	CaseID           string   `json:"case_id"`
	CaseDigest       string   `json:"case_digest"`
	ReviewerID       string   `json:"reviewer_id"`
	Verdict          Verdict  `json:"verdict"`
	RationaleDigest  string   `json:"rationale_digest"`
	CitedEvidenceIDs []string `json:"cited_evidence_ids,omitempty"`
	CastAt           string   `json:"cast_at"`
}

func voteSigningBytes(v SignedVote) ([]byte, error) {
	cited := slices.Clone(v.CitedEvidenceIDs)
	slices.Sort(cited)
	payload := voteSigningPayload{
		Domain:           domainVote,
		CaseID:           v.CaseID,
		CaseDigest:       strings.ToLower(v.CaseDigest),
		ReviewerID:       v.ReviewerID,
		Verdict:          v.Verdict,
		RationaleDigest:  RationaleDigest(v.Rationale),
		CitedEvidenceIDs: cited,
		CastAt:           v.CastAt.UTC().Format(time.RFC3339Nano),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	msg := make([]byte, len(domainVote)+1+sha256.Size*2)
	pos := copy(msg, domainVote)
	msg[pos] = 0
	hex.Encode(msg[pos+1:], sum[:])
	return msg, nil
}

// SignVote signs a reviewer ballot with priv over the canonical case-bound payload.
func SignVote(priv ed25519.PrivateKey, v SignedVote) (SignedVote, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedVote{}, fmt.Errorf("%w: invalid ed25519 private key length", ErrInvalidSignature)
	}
	if !validIdentifier(v.ReviewerID) || !validIdentifier(v.CaseID) || !IsValidSHA256Hex(strings.ToLower(v.CaseDigest)) {
		return SignedVote{}, fmt.Errorf("%w: missing or invalid vote identifiers", ErrInvalidVote)
	}
	if !v.Verdict.IsValidVote() {
		return SignedVote{}, fmt.Errorf("%w: unknown verdict %q", ErrInvalidVote, v.Verdict)
	}
	if !validText(v.Rationale, MaxRationaleBytes) {
		return SignedVote{}, fmt.Errorf("%w: rationale must be non-empty trimmed UTF-8 without control characters", ErrInvalidVote)
	}
	if v.CastAt.IsZero() {
		return SignedVote{}, fmt.Errorf("%w: cast_at is required", ErrInvalidVote)
	}
	out := v
	out.CaseDigest = strings.ToLower(v.CaseDigest)
	out.CastAt = v.CastAt.UTC()
	out.RationaleDigest = RationaleDigest(v.Rationale)
	if len(v.CitedEvidenceIDs) > 0 {
		out.CitedEvidenceIDs = slices.Clone(v.CitedEvidenceIDs)
		slices.Sort(out.CitedEvidenceIDs)
	}
	msg, err := voteSigningBytes(out)
	if err != nil {
		return SignedVote{}, err
	}
	sig := ed25519.Sign(priv, msg)
	out.Signature = hex.EncodeToString(sig)
	return out, nil
}

// VerifyVoteSignature verifies v.Signature against pub over the canonical vote payload.
func VerifyVoteSignature(pub ed25519.PublicKey, v SignedVote) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key length", ErrInvalidSignature)
	}
	sig, err := DecodeEd25519Signature(strings.ToLower(v.Signature))
	if err != nil {
		return err
	}
	msg, err := voteSigningBytes(v)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return fmt.Errorf("%w: signature verification failed for reviewer %q", ErrInvalidSignature, v.ReviewerID)
	}
	return nil
}

// ComputeBundleDigest computes the canonical SHA-256 digest of bundle
// (excluding BundleDigest and ClerkSignature).
func ComputeBundleDigest(bundle DecisionBundle) (string, error) {
	copyBundle := bundle
	copyBundle.BundleDigest = ""
	copyBundle.ClerkSignature = nil
	copyBundle.EvaluatedAt = copyBundle.EvaluatedAt.UTC()
	return domainHashJSON(domainBundle, copyBundle)
}

type clerkSigningPayload struct {
	Domain       string `json:"domain"`
	ClerkID      string `json:"clerk_id"`
	PublicKey    string `json:"public_key"`
	BundleDigest string `json:"bundle_digest"`
}

func clerkSigningMessage(clerkID, pubHex, bundleDigest string) ([]byte, error) {
	payload := clerkSigningPayload{
		Domain:       domainClerkBundle,
		ClerkID:      clerkID,
		PublicKey:    strings.ToLower(pubHex),
		BundleDigest: strings.ToLower(bundleDigest),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	msg := make([]byte, len(domainClerkBundle)+1+sha256.Size*2)
	pos := copy(msg, domainClerkBundle)
	msg[pos] = 0
	hex.Encode(msg[pos+1:], sum[:])
	return msg, nil
}

// SignDecisionBundle attaches an independent clerk Ed25519 signature binding
// clerkID, clerk public key, and bundle.BundleDigest under domainClerkBundle.
// The clerk must not conflict with any excluded party or panel reviewer.
func SignDecisionBundle(bundle DecisionBundle, clerkID string, priv ed25519.PrivateKey) (DecisionBundle, error) {
	if !validIdentifier(clerkID) {
		return DecisionBundle{}, fmt.Errorf("%w: invalid clerk id", ErrBundleVerification)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return DecisionBundle{}, fmt.Errorf("%w: invalid clerk private key", ErrInvalidSignature)
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubHex := hex.EncodeToString(pub)
	if err := validateIndependentActor(bundle.Case, clerkID, pubHex, "clerk"); err != nil {
		return DecisionBundle{}, err
	}
	digest, err := ComputeBundleDigest(bundle)
	if err != nil {
		return DecisionBundle{}, err
	}
	bundle.BundleDigest = digest
	msg, err := clerkSigningMessage(clerkID, pubHex, digest)
	if err != nil {
		return DecisionBundle{}, err
	}
	sig := ed25519.Sign(priv, msg)
	bundle.ClerkSignature = &ClerkSignature{
		ClerkID:   clerkID,
		PublicKey: pubHex,
		Signature: hex.EncodeToString(sig),
	}
	return bundle, nil
}
