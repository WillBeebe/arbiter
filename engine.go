package arbiter

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

// ValidateCase checks all structural, digest, timestamp, rule, and panel
// independence invariants on c. It fails closed on any violation.
func ValidateCase(c AppealCase) error {
	if !validIdentifier(c.CaseID) || len(c.CaseID) > 100 {
		return fmt.Errorf("%w: invalid case_id", ErrInvalidCase)
	}
	if !validIdentifier(c.HandoffID) {
		return fmt.Errorf("%w: invalid handoff_id", ErrInvalidCase)
	}
	if !validIdentifier(c.TaskID) {
		return fmt.Errorf("%w: invalid task_id", ErrInvalidCase)
	}
	if !validIdentifier(c.Scope) {
		return fmt.Errorf("%w: invalid scope", ErrInvalidCase)
	}
	if !validText(c.Summary, 4096) {
		return fmt.Errorf("%w: invalid summary", ErrInvalidCase)
	}
	if !validText(c.DisputeClaim, 4096) {
		return fmt.Errorf("%w: invalid dispute_claim", ErrInvalidCase)
	}
	if !IsValidSHA256Hex(strings.ToLower(c.HandoffDigest)) {
		return fmt.Errorf("%w: invalid handoff_digest", ErrInvalidDigest)
	}
	if !validText(c.Artifact.Name, 512) || !validOptionalText(c.Artifact.URI, 1024) || !validOptionalText(c.Artifact.MediaType, 256) {
		return fmt.Errorf("%w: invalid contested artifact metadata", ErrInvalidCase)
	}
	if !IsValidSHA256Hex(strings.ToLower(c.Artifact.SHA256)) {
		return fmt.Errorf("%w: invalid contested artifact sha256", ErrInvalidDigest)
	}

	if len(c.Evidence) == 0 || len(c.Evidence) > MaxEvidenceItems {
		return fmt.Errorf("%w: evidence must contain 1..%d items", ErrInvalidCase, MaxEvidenceItems)
	}
	seenEvidence := make(map[string]struct{}, len(c.Evidence))
	for _, ev := range c.Evidence {
		if !validIdentifier(ev.ID) || !validIdentifier(ev.Kind) || !validIdentifier(ev.SubmittedBy) || !validText(ev.Summary, 2048) {
			return fmt.Errorf("%w: invalid evidence item %q", ErrInvalidCase, ev.ID)
		}
		if !IsValidSHA256Hex(strings.ToLower(ev.SHA256)) {
			return fmt.Errorf("%w: invalid evidence sha256 for %q", ErrInvalidDigest, ev.ID)
		}
		if _, dup := seenEvidence[ev.ID]; dup {
			return fmt.Errorf("%w: duplicate evidence id %q", ErrInvalidCase, ev.ID)
		}
		seenEvidence[ev.ID] = struct{}{}
	}

	if c.OpenedAt.IsZero() || c.VoteDeadline.IsZero() || c.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: opened_at, vote_deadline, and expires_at are required", ErrInvalidCase)
	}
	if !c.VoteDeadline.After(c.OpenedAt) {
		return fmt.Errorf("%w: vote_deadline must be after opened_at", ErrInvalidCase)
	}
	if c.ExpiresAt.Before(c.VoteDeadline) {
		return fmt.Errorf("%w: expires_at must be at or after vote_deadline", ErrInvalidCase)
	}

	excludedIDs, excludedKeys, err := indexExcludedParties(c.Excluded)
	if err != nil {
		return err
	}

	if len(c.Panel) == 0 || len(c.Panel) > MaxPanelSize {
		return fmt.Errorf("%w: panel must contain 1..%d reviewers", ErrInvalidCase, MaxPanelSize)
	}
	seenPanelIDs := make(map[string]struct{}, len(c.Panel))
	seenPanelKeys := make(map[string]struct{}, len(c.Panel))
	var totalWeight uint64
	for _, r := range c.Panel {
		if err := validateReviewer(r, "panel reviewer"); err != nil {
			return err
		}
		normID := strings.ToLower(r.ID)
		normKey := strings.ToLower(r.PublicKey)
		if reason, conflict := excludedIDs[normID]; conflict {
			return fmt.Errorf("%w: panel reviewer %q is excluded (%s)", ErrPanelConflict, r.ID, reason)
		}
		if reason, conflict := excludedKeys[normKey]; conflict {
			return fmt.Errorf("%w: panel reviewer %q shares public key with excluded party (%s)", ErrPanelConflict, r.ID, reason)
		}
		if _, dup := seenPanelIDs[normID]; dup {
			return fmt.Errorf("%w: duplicate reviewer id %q", ErrDuplicatePanelMember, r.ID)
		}
		if _, dup := seenPanelKeys[normKey]; dup {
			return fmt.Errorf("%w: duplicate reviewer public key for %q", ErrDuplicatePanelMember, r.ID)
		}
		seenPanelIDs[normID] = struct{}{}
		seenPanelKeys[normKey] = struct{}{}
		totalWeight += r.EffectiveWeight()
	}

	if c.Resolver != nil {
		if err := validateReviewer(*c.Resolver, "resolver"); err != nil {
			return err
		}
		resID := strings.ToLower(c.Resolver.ID)
		resKey := strings.ToLower(c.Resolver.PublicKey)
		if reason, conflict := excludedIDs[resID]; conflict {
			return fmt.Errorf("%w: resolver %q is excluded (%s)", ErrPanelConflict, c.Resolver.ID, reason)
		}
		if reason, conflict := excludedKeys[resKey]; conflict {
			return fmt.Errorf("%w: resolver %q shares public key with excluded party (%s)", ErrPanelConflict, c.Resolver.ID, reason)
		}
		if _, dup := seenPanelIDs[resID]; dup {
			return fmt.Errorf("%w: resolver %q must be independent of voting panel", ErrPanelConflict, c.Resolver.ID)
		}
		if _, dup := seenPanelKeys[resKey]; dup {
			return fmt.Errorf("%w: resolver %q shares public key with panel reviewer", ErrPanelConflict, c.Resolver.ID)
		}
	}

	rules := normalizeRules(c.Rules)
	if !rules.TieBreak.Valid() {
		return fmt.Errorf("%w: invalid tie_break policy %q", ErrInvalidCase, rules.TieBreak)
	}
	if rules.Quorum < 1 || rules.Quorum > uint64(len(c.Panel)) {
		return fmt.Errorf("%w: quorum %d out of range 1..%d", ErrInvalidCase, rules.Quorum, len(c.Panel))
	}
	if rules.MinParticipationWeight > totalWeight {
		return fmt.Errorf("%w: min_participation_weight %d exceeds total panel weight %d", ErrInvalidCase, rules.MinParticipationWeight, totalWeight)
	}
	if rules.MinWinningVotes < 1 || rules.MinWinningVotes > uint64(len(c.Panel)) {
		return fmt.Errorf("%w: min_winning_votes %d out of range 1..%d", ErrInvalidCase, rules.MinWinningVotes, len(c.Panel))
	}
	if rules.MinWinningWeight < 1 || rules.MinWinningWeight > totalWeight {
		return fmt.Errorf("%w: min_winning_weight %d out of range 1..%d", ErrInvalidCase, rules.MinWinningWeight, totalWeight)
	}

	return nil
}

func validateReviewer(r Reviewer, label string) error {
	if !validIdentifier(r.ID) || len(r.ID) > 100 {
		return fmt.Errorf("%w: invalid %s id %q", ErrInvalidCase, label, r.ID)
	}
	if _, err := DecodeEd25519PublicKey(strings.ToLower(r.PublicKey)); err != nil {
		return fmt.Errorf("%w: %s %q: %v", ErrInvalidCase, label, r.ID, err)
	}
	if r.EncryptionKey != "" {
		if !IsValidSHA256Hex(strings.ToLower(r.EncryptionKey)) {
			return fmt.Errorf("%w: %s %q has invalid x25519 encryption_key", ErrInvalidCase, label, r.ID)
		}
		if _, err := ReviewerNexumPublic(r); err != nil {
			return fmt.Errorf("%w: %s %q has invalid nexum keypair: %v", ErrInvalidCase, label, r.ID, err)
		}
	}
	if r.Weight > MaxReviewerWeight {
		return fmt.Errorf("%w: %s %q weight %d exceeds max %d", ErrInvalidCase, label, r.ID, r.Weight, MaxReviewerWeight)
	}
	if len(r.Roles) > 16 {
		return fmt.Errorf("%w: %s %q exceeds 16 roles", ErrInvalidCase, label, r.ID)
	}
	seenRoles := make(map[string]struct{}, len(r.Roles))
	for _, role := range r.Roles {
		if !validIdentifier(role) {
			return fmt.Errorf("%w: %s %q has invalid role %q", ErrInvalidCase, label, r.ID, role)
		}
		if _, dup := seenRoles[role]; dup {
			return fmt.Errorf("%w: %s %q has duplicate role %q", ErrInvalidCase, label, r.ID, role)
		}
		seenRoles[role] = struct{}{}
	}
	return nil
}

func indexExcludedParties(ex ExcludedParties) (map[string]string, map[string]string, error) {
	ids := make(map[string]string)
	keys := make(map[string]string)

	register := func(p PartyRef, role string) error {
		if !validIdentifier(p.ID) {
			return fmt.Errorf("%w: invalid excluded %s id %q", ErrInvalidCase, role, p.ID)
		}
		if !validOptionalText(p.Role, 128) {
			return fmt.Errorf("%w: invalid excluded %s role %q", ErrInvalidCase, role, p.Role)
		}
		normID := strings.ToLower(p.ID)
		if _, exists := ids[normID]; !exists {
			ids[normID] = role
		}
		if p.PublicKey != "" {
			normKey := strings.ToLower(p.PublicKey)
			if _, err := DecodeEd25519PublicKey(normKey); err != nil {
				return fmt.Errorf("%w: excluded %s %q has invalid public_key", ErrInvalidCase, role, p.ID)
			}
			if _, exists := keys[normKey]; !exists {
				keys[normKey] = fmt.Sprintf("%s:%s", role, p.ID)
			}
		}
		return nil
	}

	if err := register(ex.Author, "author"); err != nil {
		return nil, nil, err
	}
	for _, r := range ex.OriginalReviewers {
		if err := register(r, "original_reviewer"); err != nil {
			return nil, nil, err
		}
	}
	for _, p := range ex.InterestedParties {
		if err := register(p, "interested_party"); err != nil {
			return nil, nil, err
		}
	}
	return ids, keys, nil
}

func validateIndependentActor(c AppealCase, actorID, actorPubHex, label string) error {
	excludedIDs, excludedKeys, err := indexExcludedParties(c.Excluded)
	if err != nil {
		return err
	}
	normID := strings.ToLower(actorID)
	normKey := strings.ToLower(actorPubHex)
	if reason, conflict := excludedIDs[normID]; conflict {
		return fmt.Errorf("%w: %s %q conflicts with excluded party (%s)", ErrPanelConflict, label, actorID, reason)
	}
	if reason, conflict := excludedKeys[normKey]; conflict {
		return fmt.Errorf("%w: %s %q shares public key with excluded party (%s)", ErrPanelConflict, label, actorID, reason)
	}
	for _, r := range c.Panel {
		if strings.ToLower(r.ID) == normID || strings.ToLower(r.PublicKey) == normKey {
			return fmt.Errorf("%w: %s %q must be independent of voting panel", ErrPanelConflict, label, actorID)
		}
	}
	return nil
}

// Adjudicate is the pure, deterministic appeals adjudication engine.
// It validates the case and fresh panel, verifies every pinned Ed25519 vote,
// enforces one vote per reviewer, applies quorum, tie-break, and expiry rules,
// preserves all rationales and dissenting opinions, verifies any attached
// Nexum v3.3.0 AccordBundle, and returns a verifiable DecisionBundle.
// Adjudicate performs no I/O and triggers zero external effects.
func Adjudicate(input AppealInput) (DecisionBundle, error) {
	if err := ValidateCase(input.Case); err != nil {
		return DecisionBundle{}, err
	}
	canonCase := canonicalizeCase(input.Case)
	caseDigest, err := CaseDigest(canonCase)
	if err != nil {
		return DecisionBundle{}, err
	}
	if input.EvaluatedAt.IsZero() {
		return DecisionBundle{}, fmt.Errorf("%w: evaluated_at is required", ErrInvalidCase)
	}
	evaluatedAt := input.EvaluatedAt.UTC()
	if evaluatedAt.Before(canonCase.OpenedAt) {
		return DecisionBundle{}, fmt.Errorf("%w: evaluated_at cannot precede opened_at", ErrInvalidCase)
	}

	excludedIDs, _, err := indexExcludedParties(canonCase.Excluded)
	if err != nil {
		return DecisionBundle{}, err
	}
	evidenceSet := make(map[string]struct{}, len(canonCase.Evidence))
	for _, ev := range canonCase.Evidence {
		evidenceSet[ev.ID] = struct{}{}
	}

	panelByID := make(map[string]Reviewer, len(canonCase.Panel))
	panelPubs := make(map[string]ed25519.PublicKey, len(canonCase.Panel))
	for _, r := range canonCase.Panel {
		pub, err := DecodeEd25519PublicKey(r.PublicKey)
		if err != nil {
			return DecisionBundle{}, err
		}
		panelByID[strings.ToLower(r.ID)] = r
		panelPubs[strings.ToLower(r.ID)] = pub
	}

	seenVoters := make(map[string]struct{}, len(input.Votes))
	validVotes := make([]SignedVote, 0, len(input.Votes))

	for _, rawVote := range input.Votes {
		if !validIdentifier(rawVote.ReviewerID) {
			return DecisionBundle{}, fmt.Errorf("%w: invalid reviewer_id %q", ErrInvalidVote, rawVote.ReviewerID)
		}
		normVoter := strings.ToLower(rawVote.ReviewerID)
		if reason, excluded := excludedIDs[normVoter]; excluded {
			return DecisionBundle{}, fmt.Errorf("%w: %q is excluded (%s)", ErrExcludedVoter, rawVote.ReviewerID, reason)
		}
		reviewer, ok := panelByID[normVoter]
		if !ok {
			return DecisionBundle{}, fmt.Errorf("%w: %q is not in panel", ErrUnknownReviewer, rawVote.ReviewerID)
		}
		if rawVote.ReviewerID != reviewer.ID {
			return DecisionBundle{}, fmt.Errorf("%w: reviewer_id %q does not match pinned panel id %q", ErrUnknownReviewer, rawVote.ReviewerID, reviewer.ID)
		}
		if _, dup := seenVoters[normVoter]; dup {
			return DecisionBundle{}, fmt.Errorf("%w: duplicate vote from %q", ErrDuplicateVote, rawVote.ReviewerID)
		}
		seenVoters[normVoter] = struct{}{}

		if rawVote.CaseID != canonCase.CaseID || strings.ToLower(rawVote.CaseDigest) != caseDigest {
			return DecisionBundle{}, fmt.Errorf("%w: vote from %q bound to case (%q, %s), expected (%q, %s)",
				ErrCaseBindingMismatch, rawVote.ReviewerID, rawVote.CaseID, rawVote.CaseDigest, canonCase.CaseID, caseDigest)
		}
		if !rawVote.Verdict.IsValidVote() {
			return DecisionBundle{}, fmt.Errorf("%w: invalid verdict %q from %q", ErrInvalidVote, rawVote.Verdict, rawVote.ReviewerID)
		}
		if !validText(rawVote.Rationale, MaxRationaleBytes) {
			return DecisionBundle{}, fmt.Errorf("%w: rationale from %q must be non-empty trimmed UTF-8 without control chars", ErrInvalidVote, rawVote.ReviewerID)
		}
		computedRatDigest := RationaleDigest(rawVote.Rationale)
		if rawVote.RationaleDigest != "" && strings.ToLower(rawVote.RationaleDigest) != computedRatDigest {
			return DecisionBundle{}, fmt.Errorf("%w: rationale_digest mismatch for %q", ErrInvalidVote, rawVote.ReviewerID)
		}
		if rawVote.CastAt.IsZero() {
			return DecisionBundle{}, fmt.Errorf("%w: missing cast_at from %q", ErrVoteOutsideWindow, rawVote.ReviewerID)
		}
		castAt := rawVote.CastAt.UTC()
		if castAt.Before(canonCase.OpenedAt) || castAt.After(canonCase.VoteDeadline) || castAt.After(evaluatedAt) {
			return DecisionBundle{}, fmt.Errorf("%w: vote from %q at %s outside [%s, %s] (evaluated_at %s)",
				ErrVoteOutsideWindow, rawVote.ReviewerID, castAt.Format(time.RFC3339),
				canonCase.OpenedAt.Format(time.RFC3339), canonCase.VoteDeadline.Format(time.RFC3339),
				evaluatedAt.Format(time.RFC3339))
		}

		cited := make([]string, 0, len(rawVote.CitedEvidenceIDs))
		seenCited := make(map[string]struct{}, len(rawVote.CitedEvidenceIDs))
		for _, evID := range rawVote.CitedEvidenceIDs {
			if _, ok := evidenceSet[evID]; !ok {
				return DecisionBundle{}, fmt.Errorf("%w: reviewer %q cited unknown evidence %q", ErrUnknownEvidence, rawVote.ReviewerID, evID)
			}
			if _, dup := seenCited[evID]; dup {
				return DecisionBundle{}, fmt.Errorf("%w: reviewer %q cited duplicate evidence %q", ErrUnknownEvidence, rawVote.ReviewerID, evID)
			}
			seenCited[evID] = struct{}{}
			cited = append(cited, evID)
		}
		slices.Sort(cited)
		if len(cited) == 0 {
			cited = nil
		}

		normVote := SignedVote{
			ReviewerID:       reviewer.ID,
			CaseID:           canonCase.CaseID,
			CaseDigest:       caseDigest,
			Verdict:          rawVote.Verdict,
			Rationale:        rawVote.Rationale,
			RationaleDigest:  computedRatDigest,
			CitedEvidenceIDs: cited,
			CastAt:           castAt,
			Signature:        strings.ToLower(rawVote.Signature),
		}
		if err := VerifyVoteSignature(panelPubs[normVoter], normVote); err != nil {
			return DecisionBundle{}, err
		}
		validVotes = append(validVotes, normVote)
	}

	slices.SortFunc(validVotes, func(a, b SignedVote) int {
		return strings.Compare(a.ReviewerID, b.ReviewerID)
	})

	rules := canonCase.Rules
	tallyIdx := make(map[Verdict]int, 3)
	tallies := make([]VerdictTally, 0, 3)
	for i, v := range DecisionVerdicts() {
		tallyIdx[v] = i
		tallies = append(tallies, VerdictTally{
			Verdict:          v,
			NexumDisposition: v.NexumDisposition(),
			Priority:         v.Priority(),
		})
	}

	var partCount, partWeight uint64
	var abstainCount, abstainWeight uint64
	var abstainers []string

	for _, vote := range validVotes {
		w := panelByID[strings.ToLower(vote.ReviewerID)].EffectiveWeight()
		partCount++
		partWeight += w
		if vote.Verdict == VerdictAbstain {
			abstainCount++
			abstainWeight += w
			abstainers = append(abstainers, vote.ReviewerID)
			continue
		}
		idx := tallyIdx[vote.Verdict]
		tallies[idx].VoteCount++
		tallies[idx].VoteWeight += w
		tallies[idx].Voters = append(tallies[idx].Voters, vote.ReviewerID)
	}
	slices.Sort(abstainers)
	for i := range tallies {
		slices.Sort(tallies[i].Voters)
		tallies[i].Eligible = tallies[i].VoteCount >= rules.MinWinningVotes && tallies[i].VoteWeight >= rules.MinWinningWeight
	}

	bundle := DecisionBundle{
		Schema:              DecisionBundleSchema,
		Case:                canonCase,
		CaseDigest:          caseDigest,
		EvaluatedAt:         evaluatedAt,
		QuorumRequired:      rules.Quorum,
		ParticipatingCount:  partCount,
		ParticipatingWeight: partWeight,
		AbstainCount:        abstainCount,
		AbstainWeight:       abstainWeight,
		Abstainers:          abstainers,
		Tallies:             tallies,
		Votes:               validVotes,
		EffectsPolicy:       EffectsPolicyNone,
	}

	// Deterministic expiry takes precedence once evaluated_at >= expires_at.
	if !evaluatedAt.Before(canonCase.ExpiresAt) {
		bundle.Outcome = OutcomeExpired
		bundle.ExpiryReason = "deadline_expired"
	} else {
		resolveOutcome(&bundle, panelByID)
	}

	accordProof, err := evaluateAccordProof(canonCase, caseDigest, bundle, input.AccordBundle, input.AccordHead)
	if err != nil {
		return DecisionBundle{}, err
	}
	bundle.Accord = accordProof

	bundleDigest, err := ComputeBundleDigest(bundle)
	if err != nil {
		return DecisionBundle{}, err
	}
	bundle.BundleDigest = bundleDigest
	return bundle, nil
}

func resolveOutcome(bundle *DecisionBundle, panelByID map[string]Reviewer) {
	rules := bundle.Case.Rules

	if bundle.ParticipatingCount < rules.Quorum || bundle.ParticipatingWeight < rules.MinParticipationWeight {
		bundle.Outcome = OutcomeDeadlocked
		bundle.DeadlockReason = DeadlockQuorumNotMet
		return
	}

	var eligible []VerdictTally
	for _, t := range bundle.Tallies {
		if t.Eligible {
			eligible = append(eligible, t)
		}
	}
	if len(eligible) == 0 {
		bundle.Outcome = OutcomeDeadlocked
		bundle.DeadlockReason = DeadlockNoThresholdMet
		return
	}

	var maxWeight uint64
	for _, t := range eligible {
		if t.VoteWeight > maxWeight {
			maxWeight = t.VoteWeight
		}
	}
	contenders := make([]VerdictTally, 0, len(eligible))
	for _, t := range eligible {
		if t.VoteWeight == maxWeight {
			contenders = append(contenders, t)
		}
	}

	if len(contenders) > 1 {
		switch rules.TieBreak {
		case TieBreakDeadlock:
			bundle.Outcome = OutcomeDeadlocked
			bundle.DeadlockReason = DeadlockUnbrokenTie
			bundle.TiedVerdicts = sortedContenderVerdicts(contenders)
			return

		case TieBreakPriority:
			minPrio := contenders[0].Priority
			for _, t := range contenders[1:] {
				if t.Priority < minPrio {
					minPrio = t.Priority
				}
			}
			narrowed := make([]VerdictTally, 0, len(contenders))
			for _, t := range contenders {
				if t.Priority == minPrio {
					narrowed = append(narrowed, t)
				}
			}
			contenders = narrowed
			if len(contenders) > 1 {
				bundle.Outcome = OutcomeDeadlocked
				bundle.DeadlockReason = DeadlockUnbrokenTie
				bundle.TiedVerdicts = sortedContenderVerdicts(contenders)
				return
			}

		case TieBreakFewestDissents:
			// Matches Nexum Accord semantics: with single-choice approvals and no
			// separate per-option dissent ballots, tied contenders remain tied.
			bundle.Outcome = OutcomeDeadlocked
			bundle.DeadlockReason = DeadlockUnbrokenTie
			bundle.TiedVerdicts = sortedContenderVerdicts(contenders)
			return

		case TieBreakLexicographic:
			// contenders inherits canonical sorted verdict order from bundle.Tallies.
			contenders = contenders[:1]
		}
	}

	winner := contenders[0].Verdict
	bundle.Outcome = OutcomeDecided
	bundle.WinningVerdict = winner
	bundle.NexumDisposition = winner.NexumDisposition()

	var dissents []DissentRecord
	for _, vote := range bundle.Votes {
		if vote.Verdict == winner || vote.Verdict == VerdictAbstain {
			continue
		}
		w := panelByID[strings.ToLower(vote.ReviewerID)].EffectiveWeight()
		dissents = append(dissents, DissentRecord{
			ReviewerID:       vote.ReviewerID,
			Verdict:          vote.Verdict,
			AgainstVerdict:   winner,
			Weight:           w,
			Rationale:        vote.Rationale,
			RationaleDigest:  vote.RationaleDigest,
			CitedEvidenceIDs: slices.Clone(vote.CitedEvidenceIDs),
			CastAt:           vote.CastAt,
			Signature:        vote.Signature,
		})
	}
	if len(dissents) > 0 {
		slices.SortFunc(dissents, func(a, b DissentRecord) int {
			return strings.Compare(a.ReviewerID, b.ReviewerID)
		})
		bundle.Dissents = dissents
	}
}

func sortedContenderVerdicts(contenders []VerdictTally) []Verdict {
	out := make([]Verdict, len(contenders))
	for i, t := range contenders {
		out[i] = t.Verdict
	}
	slices.Sort(out)
	return out
}

// VerifyBundle independently verifies a DecisionBundle offline with zero private keys.
// It re-executes full validation, signature verification, deterministic tallying,
// dissent preservation checks, bundle digest & optional clerk signature checks,
// and Nexum v3.3.0 Accord replay verification when attached.
func VerifyBundle(bundle DecisionBundle) error {
	return VerifyBundleWithOptions(bundle, VerifyOptions{})
}

// VerifyBundleWithOptions verifies bundle offline and enforces optional clerk
// signature requirements and operator-pinned independent clerk identities.
func VerifyBundleWithOptions(bundle DecisionBundle, opts VerifyOptions) error {
	if bundle.Schema != DecisionBundleSchema {
		return fmt.Errorf("%w: unexpected schema %q", ErrBundleVerification, bundle.Schema)
	}
	if bundle.EffectsPolicy != EffectsPolicyNone {
		return fmt.Errorf("%w: unexpected effects_policy %q", ErrBundleVerification, bundle.EffectsPolicy)
	}

	var accordBundle *nex.AccordBundle
	var accordHead string
	if bundle.Accord != nil {
		accordBundle = bundle.Accord.Bundle
		accordHead = bundle.Accord.AccordHead
	}

	recomputed, err := Adjudicate(AppealInput{
		Case:         bundle.Case,
		Votes:        bundle.Votes,
		EvaluatedAt:  bundle.EvaluatedAt,
		AccordBundle: accordBundle,
		AccordHead:   accordHead,
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBundleVerification, err)
	}

	if strings.ToLower(bundle.CaseDigest) != recomputed.CaseDigest {
		return fmt.Errorf("%w: case_digest mismatch", ErrBundleVerification)
	}
	if bundle.Outcome != recomputed.Outcome ||
		bundle.WinningVerdict != recomputed.WinningVerdict ||
		bundle.NexumDisposition != recomputed.NexumDisposition ||
		bundle.DeadlockReason != recomputed.DeadlockReason ||
		bundle.ExpiryReason != recomputed.ExpiryReason ||
		!slices.Equal(bundle.TiedVerdicts, recomputed.TiedVerdicts) {
		return fmt.Errorf("%w: outcome does not match deterministic adjudication", ErrBundleVerification)
	}
	if bundle.QuorumRequired != recomputed.QuorumRequired ||
		bundle.ParticipatingCount != recomputed.ParticipatingCount ||
		bundle.ParticipatingWeight != recomputed.ParticipatingWeight ||
		bundle.AbstainCount != recomputed.AbstainCount ||
		bundle.AbstainWeight != recomputed.AbstainWeight ||
		!slices.Equal(bundle.Abstainers, recomputed.Abstainers) {
		return fmt.Errorf("%w: participation summary mismatch", ErrBundleVerification)
	}
	if !equalTallies(bundle.Tallies, recomputed.Tallies) {
		return fmt.Errorf("%w: tallies mismatch", ErrBundleVerification)
	}
	if !equalDissents(bundle.Dissents, recomputed.Dissents) {
		return fmt.Errorf("%w: dissents mismatch (dissenting votes or rationales altered)", ErrBundleVerification)
	}

	if (bundle.Accord == nil) != (recomputed.Accord == nil) {
		return fmt.Errorf("%w: accord proof presence mismatch", ErrBundleVerification)
	}
	if bundle.Accord != nil {
		if bundle.Accord.AccordID != recomputed.Accord.AccordID ||
			bundle.Accord.AccordHead != recomputed.Accord.AccordHead ||
			bundle.Accord.Phase != recomputed.Accord.Phase ||
			bundle.Accord.WinningOptionID != recomputed.Accord.WinningOptionID ||
			bundle.Accord.WinningCommitment != recomputed.Accord.WinningCommitment ||
			bundle.Accord.OutcomeHash != recomputed.Accord.OutcomeHash ||
			bundle.Accord.BundleVerified != recomputed.Accord.BundleVerified ||
			bundle.Accord.DispositionAuthorized != recomputed.Accord.DispositionAuthorized ||
			!maps.Equal(bundle.Accord.DispositionCommitments, recomputed.Accord.DispositionCommitments) {
			return fmt.Errorf("%w: accord proof metadata mismatch", ErrBundleVerification)
		}
	}

	expectedDigest, err := ComputeBundleDigest(bundle)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBundleVerification, err)
	}
	if strings.ToLower(bundle.BundleDigest) != expectedDigest || expectedDigest != recomputed.BundleDigest {
		return fmt.Errorf("%w: bundle_digest mismatch", ErrBundleVerification)
	}

	if len(opts.PinnedClerks) > 0 {
		for _, pin := range opts.PinnedClerks {
			if err := validateReviewer(pin, "pinned clerk"); err != nil {
				return fmt.Errorf("%w: %w", ErrBundleVerification, err)
			}
			if err := validateIndependentActor(recomputed.Case, pin.ID, strings.ToLower(pin.PublicKey), "pinned clerk"); err != nil {
				return fmt.Errorf("%w: %w", ErrBundleVerification, err)
			}
		}
	}

	if (opts.RequireClerkSignature || len(opts.PinnedClerks) > 0) && bundle.ClerkSignature == nil {
		return fmt.Errorf("%w: clerk signature is required", ErrBundleVerification)
	}

	if bundle.ClerkSignature != nil {
		cs := bundle.ClerkSignature
		if !validIdentifier(cs.ClerkID) {
			return fmt.Errorf("%w: invalid clerk_id", ErrBundleVerification)
		}
		normPub := strings.ToLower(cs.PublicKey)
		pub, err := DecodeEd25519PublicKey(normPub)
		if err != nil {
			return fmt.Errorf("%w: invalid clerk public_key: %v", ErrBundleVerification, err)
		}
		if err := validateIndependentActor(recomputed.Case, cs.ClerkID, normPub, "clerk"); err != nil {
			return fmt.Errorf("%w: %w", ErrBundleVerification, err)
		}
		if recomputed.Case.Resolver != nil {
			sameID := strings.EqualFold(cs.ClerkID, recomputed.Case.Resolver.ID)
			sameKey := normPub == recomputed.Case.Resolver.PublicKey
			if sameID != sameKey {
				return fmt.Errorf("%w: clerk signature identity mismatches pinned case.resolver", ErrBundleVerification)
			}
		}
		if len(opts.PinnedClerks) > 0 {
			matched := false
			for _, pin := range opts.PinnedClerks {
				if cs.ClerkID == pin.ID && normPub == strings.ToLower(pin.PublicKey) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("%w: clerk (%q, %s) does not match any pinned clerk", ErrBundleVerification, cs.ClerkID, normPub)
			}
		}
		sig, err := DecodeEd25519Signature(strings.ToLower(cs.Signature))
		if err != nil {
			return fmt.Errorf("%w: %w", ErrBundleVerification, err)
		}
		msg, err := clerkSigningMessage(cs.ClerkID, normPub, expectedDigest)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBundleVerification, err)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return fmt.Errorf("%w: %w: clerk signature invalid", ErrBundleVerification, ErrInvalidSignature)
		}
	}

	return nil
}

func equalTallies(a, b []VerdictTally) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Verdict != b[i].Verdict ||
			a[i].NexumDisposition != b[i].NexumDisposition ||
			a[i].Priority != b[i].Priority ||
			a[i].VoteCount != b[i].VoteCount ||
			a[i].VoteWeight != b[i].VoteWeight ||
			a[i].Eligible != b[i].Eligible ||
			!slices.Equal(a[i].Voters, b[i].Voters) {
			return false
		}
	}
	return true
}

func equalDissents(a, b []DissentRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ReviewerID != b[i].ReviewerID ||
			a[i].Verdict != b[i].Verdict ||
			a[i].AgainstVerdict != b[i].AgainstVerdict ||
			a[i].Weight != b[i].Weight ||
			a[i].Rationale != b[i].Rationale ||
			a[i].RationaleDigest != b[i].RationaleDigest ||
			!slices.Equal(a[i].CitedEvidenceIDs, b[i].CitedEvidenceIDs) ||
			!a[i].CastAt.UTC().Equal(b[i].CastAt.UTC()) ||
			strings.ToLower(a[i].Signature) != strings.ToLower(b[i].Signature) {
			return false
		}
	}
	return true
}

// Helper for callers constructing deterministic tests or CLI summaries.
func HexEncodeKey(b []byte) string {
	return hex.EncodeToString(b)
}
