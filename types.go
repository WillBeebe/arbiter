package arbiter

import (
	"errors"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	// DecisionBundleSchema identifies the versioned verifiable decision bundle format.
	DecisionBundleSchema = "arbiter.decision-bundle/v1"

	// AgentReportSchema identifies the Legatus-compatible CLI report envelope.
	AgentReportSchema = "agent-report/v1"

	// EffectsPolicyNone explicitly documents that adjudication causes no
	// automatic external side effects.
	EffectsPolicyNone = "none"

	// MaxRationaleBytes bounds reviewer rationale text size.
	MaxRationaleBytes = 4096

	// MaxPanelSize mirrors Nexum Accord participant bounds.
	MaxPanelSize = 250

	// MaxEvidenceItems bounds the number of submitted evidence items per appeal.
	MaxEvidenceItems = 64

	// MaxReviewerWeight prevents arithmetic overflow in weighted tallies.
	MaxReviewerWeight = 1_000_000
)

// Verdict represents a panel reviewer's adjudication choice on a disputed handoff.
type Verdict string

const (
	// VerdictReject invalidates the contested handoff (Nexum disposition "refuse").
	VerdictReject Verdict = "reject_handoff"

	// VerdictRemand returns the contested handoff for remediation (Nexum disposition "remediate").
	VerdictRemand Verdict = "remand_for_rework"

	// VerdictUphold affirms the contested handoff as delivered (Nexum disposition "continue").
	VerdictUphold Verdict = "uphold_handoff"

	// VerdictAbstain counts toward participation quorum without endorsing a disposition.
	VerdictAbstain Verdict = "abstain"
)

// DecisionVerdicts returns the canonical sorted list of non-abstaining verdicts.
func DecisionVerdicts() []Verdict {
	return []Verdict{VerdictReject, VerdictRemand, VerdictUphold}
}

// IsDecision reports whether v is one of the concrete appeal dispositions.
func (v Verdict) IsDecision() bool {
	switch v {
	case VerdictReject, VerdictRemand, VerdictUphold:
		return true
	default:
		return false
	}
}

// IsValidVote reports whether v is an allowed ballot verdict.
func (v Verdict) IsValidVote() bool {
	return v.IsDecision() || v == VerdictAbstain
}

// NexumDisposition maps an appeal verdict to a Nexum v3.3.0 Accord BindingDisposition.
func (v Verdict) NexumDisposition() string {
	switch v {
	case VerdictReject:
		return "refuse"
	case VerdictRemand:
		return "remediate"
	case VerdictUphold:
		return "continue"
	default:
		return ""
	}
}

// Priority returns the deterministic tie-break priority (lower number wins under TieBreakPriority).
// More protective remedies have higher precedence: reject (1) < remand (2) < uphold (3).
func (v Verdict) Priority() uint32 {
	switch v {
	case VerdictReject:
		return 1
	case VerdictRemand:
		return 2
	case VerdictUphold:
		return 3
	default:
		return 0
	}
}

// TieBreakPolicy controls how equal top vote weights are resolved deterministically.
type TieBreakPolicy string

const (
	// TieBreakDeadlock fails safe into a deadlocked outcome on equal top weight.
	TieBreakDeadlock TieBreakPolicy = "deadlock"

	// TieBreakPriority selects the tied verdict with the lowest Priority value
	// (reject_handoff < remand_for_rework < uphold_handoff).
	TieBreakPriority TieBreakPolicy = "priority"

	// TieBreakFewestDissents mirrors Nexum Accord TieBreakFewestDissents.
	TieBreakFewestDissents TieBreakPolicy = "fewest_dissents"

	// TieBreakLexicographic selects the lexicographically smallest verdict ID.
	TieBreakLexicographic TieBreakPolicy = "lexicographic"
)

// Valid reports whether p is a supported tie-break policy.
func (p TieBreakPolicy) Valid() bool {
	switch p {
	case TieBreakDeadlock, TieBreakPriority, TieBreakFewestDissents, TieBreakLexicographic:
		return true
	default:
		return false
	}
}

// OutcomeStatus is the terminal adjudication result.
type OutcomeStatus string

const (
	OutcomeDecided    OutcomeStatus = "decided"
	OutcomeDeadlocked OutcomeStatus = "deadlocked"
	OutcomeExpired    OutcomeStatus = "expired"
)

// DeadlockReason identifies why adjudication reached no winning verdict.
type DeadlockReason string

const (
	DeadlockQuorumNotMet   DeadlockReason = "quorum_not_met"
	DeadlockNoThresholdMet DeadlockReason = "no_option_met_threshold"
	DeadlockUnbrokenTie    DeadlockReason = "unbroken_tie"
)

// Sentinel errors returned by the adjudication engine and bundle verifier.
var (
	ErrInvalidCase          = errors.New("arbiter: invalid appeal case")
	ErrInvalidDigest        = errors.New("arbiter: invalid sha256 digest")
	ErrPanelConflict        = errors.New("arbiter: panel member conflicts with excluded party")
	ErrDuplicatePanelMember = errors.New("arbiter: duplicate panel reviewer id or public key")
	ErrInvalidVote          = errors.New("arbiter: invalid vote")
	ErrUnknownReviewer      = errors.New("arbiter: voter is not on the independent panel")
	ErrExcludedVoter        = errors.New("arbiter: excluded party attempted to vote")
	ErrDuplicateVote        = errors.New("arbiter: reviewer submitted more than one vote")
	ErrInvalidSignature     = errors.New("arbiter: invalid ed25519 signature")
	ErrCaseBindingMismatch  = errors.New("arbiter: vote does not match case id or case digest")
	ErrVoteOutsideWindow    = errors.New("arbiter: vote cast outside permitted voting window")
	ErrUnknownEvidence      = errors.New("arbiter: vote cites unknown or duplicate evidence id")
	ErrAccordMismatch       = errors.New("arbiter: nexum accord proof invalid or inconsistent with appeal")
	ErrBundleVerification   = errors.New("arbiter: decision bundle verification failed")
)

// ArtifactRef binds the appeal to the exact contested deliverable digest.
type ArtifactRef struct {
	Name      string `json:"name"`
	URI       string `json:"uri,omitempty"`
	MediaType string `json:"media_type,omitempty"`
	SHA256    string `json:"sha256"`
}

// EvidenceItem binds one submitted piece of appeal evidence to its SHA-256 digest.
type EvidenceItem struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	SubmittedBy string `json:"submitted_by"`
	Summary     string `json:"summary"`
	SHA256      string `json:"sha256"`
}

// PartyRef identifies an excluded actor by ID and optional pinned Ed25519 public key.
type PartyRef struct {
	ID        string `json:"id"`
	Role      string `json:"role,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
}

// ExcludedParties enumerates all actors barred from serving on the fresh appeals panel
// or acting as the independent resolver.
type ExcludedParties struct {
	Author            PartyRef   `json:"author"`
	OriginalReviewers []PartyRef `json:"original_reviewers,omitempty"`
	InterestedParties []PartyRef `json:"interested_parties,omitempty"`
}

// Reviewer defines one operator-pinned member of the fresh independent appeals panel
// (or the independent Accord resolver/clerk).
type Reviewer struct {
	ID            string   `json:"id"`
	PublicKey     string   `json:"public_key"`
	EncryptionKey string   `json:"encryption_key,omitempty"`
	Weight        uint64   `json:"weight,omitempty"`
	Roles         []string `json:"roles,omitempty"`
}

// EffectiveWeight returns r.Weight or 1 when omitted.
func (r Reviewer) EffectiveWeight() uint64 {
	if r.Weight == 0 {
		return 1
	}
	return r.Weight
}

// Rules configures quorum, approval threshold, and deterministic tie-breaking.
type Rules struct {
	Quorum                 uint64         `json:"quorum"`
	MinParticipationWeight uint64         `json:"min_participation_weight,omitempty"`
	MinWinningVotes        uint64         `json:"min_winning_votes,omitempty"`
	MinWinningWeight       uint64         `json:"min_winning_weight,omitempty"`
	TieBreak               TieBreakPolicy `json:"tie_break,omitempty"`
}

// AppealCase is the immutable, digest-bound specification of a disputed task handoff appeal.
type AppealCase struct {
	CaseID        string          `json:"case_id"`
	HandoffID     string          `json:"handoff_id"`
	TaskID        string          `json:"task_id"`
	Scope         string          `json:"scope"`
	Summary       string          `json:"summary"`
	DisputeClaim  string          `json:"dispute_claim"`
	HandoffDigest string          `json:"handoff_digest"`
	Artifact      ArtifactRef     `json:"artifact"`
	Evidence      []EvidenceItem  `json:"evidence"`
	Excluded      ExcludedParties `json:"excluded"`
	Panel         []Reviewer      `json:"panel"`
	Resolver      *Reviewer       `json:"resolver,omitempty"`
	Rules         Rules           `json:"rules"`
	OpenedAt      time.Time       `json:"opened_at"`
	VoteDeadline  time.Time       `json:"vote_deadline"`
	ExpiresAt     time.Time       `json:"expires_at"`
}

// SignedVote is one panel reviewer's pinned Ed25519-signed ballot bound to CaseDigest.
type SignedVote struct {
	ReviewerID       string    `json:"reviewer_id"`
	CaseID           string    `json:"case_id"`
	CaseDigest       string    `json:"case_digest"`
	Verdict          Verdict   `json:"verdict"`
	Rationale        string    `json:"rationale"`
	RationaleDigest  string    `json:"rationale_digest,omitempty"`
	CitedEvidenceIDs []string  `json:"cited_evidence_ids,omitempty"`
	CastAt           time.Time `json:"cast_at"`
	Signature        string    `json:"signature"`
}

// AppealInput is the JSON input accepted by Adjudicate and `arbiter adjudicate`.
type AppealInput struct {
	Case         AppealCase        `json:"case"`
	Votes        []SignedVote      `json:"votes"`
	EvaluatedAt  time.Time         `json:"evaluated_at"`
	AccordBundle *nex.AccordBundle `json:"accord_bundle,omitempty"`
	AccordHead   string            `json:"accord_head,omitempty"`
}

// VerdictTally summarizes votes and eligibility for one concrete decision verdict.
type VerdictTally struct {
	Verdict          Verdict  `json:"verdict"`
	NexumDisposition string   `json:"nexum_disposition"`
	Priority         uint32   `json:"priority"`
	VoteCount        uint64   `json:"vote_count"`
	VoteWeight       uint64   `json:"vote_weight"`
	Voters           []string `json:"voters,omitempty"`
	Eligible         bool     `json:"eligible"`
}

// DissentRecord preserves a dissenting panel member's minority verdict, full
// rationale, cited evidence, and signature alongside the winning decision.
type DissentRecord struct {
	ReviewerID       string    `json:"reviewer_id"`
	Verdict          Verdict   `json:"verdict"`
	AgainstVerdict   Verdict   `json:"against_verdict"`
	Weight           uint64    `json:"weight"`
	Rationale        string    `json:"rationale"`
	RationaleDigest  string    `json:"rationale_digest"`
	CitedEvidenceIDs []string  `json:"cited_evidence_ids,omitempty"`
	CastAt           time.Time `json:"cast_at"`
	Signature        string    `json:"signature"`
}

// AccordProof captures Nexum v3.3.0 Accord commitments and offline replay verification.
type AccordProof struct {
	AccordID               string            `json:"accord_id"`
	AccordHead             string            `json:"accord_head,omitempty"`
	Phase                  string            `json:"phase,omitempty"`
	WinningOptionID        string            `json:"winning_option_id,omitempty"`
	WinningCommitment      string            `json:"winning_commitment,omitempty"`
	OutcomeHash            string            `json:"outcome_hash,omitempty"`
	DispositionCommitments map[string]string `json:"disposition_commitments"`
	BundleVerified         bool              `json:"bundle_verified"`
	DispositionAuthorized  bool              `json:"disposition_authorized"`
	Bundle                 *nex.AccordBundle `json:"bundle,omitempty"`
}

// ClerkSignature is an optional independent Ed25519 signature sealing the DecisionBundle.
type ClerkSignature struct {
	ClerkID   string `json:"clerk_id"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

// VerifyOptions configures optional strict verification constraints for VerifyBundleWithOptions.
type VerifyOptions struct {
	// RequireClerkSignature fails verification if DecisionBundle.ClerkSignature is absent.
	RequireClerkSignature bool

	// PinnedClerks restricts accepted clerk signatures to operator-pinned independent
	// (ID, PublicKey) pairs. When non-empty, a valid matching ClerkSignature is required.
	PinnedClerks []Reviewer
}

// DecisionBundle is the self-contained, offline-verifiable adjudication output.
type DecisionBundle struct {
	Schema              string          `json:"schema"`
	Case                AppealCase      `json:"case"`
	CaseDigest          string          `json:"case_digest"`
	EvaluatedAt         time.Time       `json:"evaluated_at"`
	Outcome             OutcomeStatus   `json:"outcome"`
	WinningVerdict      Verdict         `json:"winning_verdict,omitempty"`
	NexumDisposition    string          `json:"nexum_disposition,omitempty"`
	DeadlockReason      DeadlockReason  `json:"deadlock_reason,omitempty"`
	TiedVerdicts        []Verdict       `json:"tied_verdicts,omitempty"`
	ExpiryReason        string          `json:"expiry_reason,omitempty"`
	QuorumRequired      uint64          `json:"quorum_required"`
	ParticipatingCount  uint64          `json:"participating_count"`
	ParticipatingWeight uint64          `json:"participating_weight"`
	AbstainCount        uint64          `json:"abstain_count"`
	AbstainWeight       uint64          `json:"abstain_weight"`
	Abstainers          []string        `json:"abstainers,omitempty"`
	Tallies             []VerdictTally  `json:"tallies"`
	Votes               []SignedVote    `json:"votes"`
	Dissents            []DissentRecord `json:"dissents,omitempty"`
	EffectsPolicy       string          `json:"effects_policy"`
	Accord              *AccordProof    `json:"accord,omitempty"`
	BundleDigest        string          `json:"bundle_digest"`
	ClerkSignature      *ClerkSignature `json:"clerk_signature,omitempty"`
}

// AgentReport is the Legatus-compatible JSON report envelope emitted by `arbiter demo`.
type AgentReport struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Result  any    `json:"result"`
}
