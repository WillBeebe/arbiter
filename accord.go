package arbiter

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

// ReviewerNexumPublic builds a validated nex.Public identity for a reviewer.
// When EncryptionKey is supplied, it is used directly. When omitted, a
// deterministic non-confidential placeholder X25519 public key is used strictly
// to satisfy Nexum public-ballot Accord participant validation; such
// placeholder keys MUST NOT be used for confidential encryption.
func ReviewerNexumPublic(r Reviewer) (nex.Public, error) {
	edPub, err := DecodeEd25519PublicKey(strings.ToLower(r.PublicKey))
	if err != nil {
		return nex.Public{}, err
	}
	var encPub []byte
	if r.EncryptionKey != "" {
		encPub, err = hex.DecodeString(strings.ToLower(r.EncryptionKey))
		if err != nil || len(encPub) != 32 {
			return nex.Public{}, fmt.Errorf("%w: invalid x25519 encryption_key", ErrInvalidCase)
		}
	} else {
		_, encPub, err = derivePublicBallotPlaceholderX25519(edPub)
		if err != nil {
			return nex.Public{}, err
		}
	}
	pub := nex.Public{
		Signing:    edPub,
		Encryption: encPub,
	}
	if err := pub.Validate(); err != nil {
		return nex.Public{}, fmt.Errorf("%w: invalid nexum public identity: %v", ErrInvalidCase, err)
	}
	return pub, nil
}

// publicBallotAccordSigner wraps an Ed25519 private key in a temporary
// nex.Identity strictly for signing public-ballot nex.AccordCommand messages.
// The derived X25519 placeholder is non-confidential and never leaves this
// package. Callers requiring confidential Nexum identities must supply
// independently generated nex.Identity values via BuildSignedAccordBundleWithIdentities.
func publicBallotAccordSigner(priv ed25519.PrivateKey) (nex.Identity, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nex.Identity{}, fmt.Errorf("%w: invalid ed25519 private key length", ErrInvalidSignature)
	}
	pub := priv.Public().(ed25519.PublicKey)
	encPriv, _, err := derivePublicBallotPlaceholderX25519(pub)
	if err != nil {
		return nex.Identity{}, err
	}
	id := nex.Identity{
		Signing:    priv,
		Encryption: encPriv,
	}
	if _, err := id.Public(); err != nil {
		return nex.Identity{}, err
	}
	return id, nil
}

func verdictTitle(v Verdict) string {
	switch v {
	case VerdictReject:
		return "Reject contested handoff"
	case VerdictRemand:
		return "Remand contested handoff for rework"
	case VerdictUphold:
		return "Uphold contested handoff"
	default:
		return string(v)
	}
}

func mapTieBreakToNexum(p TieBreakPolicy) nex.TieBreakPolicy {
	switch p {
	case TieBreakPriority:
		return nex.TieBreakLowestPriority
	case TieBreakFewestDissents:
		return nex.TieBreakFewestDissents
	case TieBreakLexicographic:
		return nex.TieBreakLexicographicID
	default:
		return nex.TieBreakDeadlock
	}
}

func accordLimitsHash(caseDigest, actorID, kind string) string {
	return domainHashBytes(domainLimitsHash, []byte(caseDigest+"|"+actorID+"|"+kind))
}

func syntheticResolverForSpec(caseDigest string) (Reviewer, error) {
	seedRaw := domainHashBytes("arbiter/synthetic-resolver/v1", []byte(caseDigest))
	seed, err := hex.DecodeString(seedRaw)
	if err != nil {
		return Reviewer{}, err
	}
	priv := ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize])
	pub := priv.Public().(ed25519.PublicKey)
	return Reviewer{
		ID:        "arbiter-spec-resolver",
		PublicKey: hex.EncodeToString(pub),
	}, nil
}

// BuildAccordSpec compiles an AppealCase into a canonical, validated Nexum v3.3.0
// AccordSpec binding all panel members, an independent resolver, quorum/tie-break
// rules, PolicyHash = CaseDigest, and BindingDisposition options for each verdict.
func BuildAccordSpec(c AppealCase) (nex.AccordSpec, map[string]string, error) {
	if err := ValidateCase(c); err != nil {
		return nex.AccordSpec{}, nil, err
	}
	canon := canonicalizeCase(c)
	caseDigest, err := CaseDigest(canon)
	if err != nil {
		return nex.AccordSpec{}, nil, err
	}
	return buildAccordSpecCanonical(canon, caseDigest)
}

func buildAccordSpecCanonical(canon AppealCase, caseDigest string) (nex.AccordSpec, map[string]string, error) {
	var resolver Reviewer
	if canon.Resolver != nil {
		resolver = *canon.Resolver
	} else {
		var err error
		resolver, err = syntheticResolverForSpec(caseDigest)
		if err != nil {
			return nex.AccordSpec{}, nil, err
		}
	}

	voteByHeight := uint64(len(canon.Panel) + 2)
	resolveByHeight := voteByHeight + 1
	maxEvents := uint32(len(canon.Panel) + 4)
	if maxEvents < 8 {
		maxEvents = 8
	}

	participants := make([]nex.Public, 0, len(canon.Panel)+1)
	roles := make([]nex.AccordRoleGrant, 0, len(canon.Panel)+1)

	for _, r := range canon.Panel {
		pub, err := ReviewerNexumPublic(r)
		if err != nil {
			return nex.AccordSpec{}, nil, err
		}
		participants = append(participants, pub)
		roles = append(roles, nex.AccordRoleGrant{
			ID:              "voter-" + r.ID,
			Actor:           pub.ID(),
			Scope:           canon.Scope,
			DomainRoles:     slices.Clone(r.Roles),
			Permissions:     []nex.AccordPermission{nex.AccordPermitVote},
			Weight:          r.EffectiveWeight(),
			ExpiresAtHeight: voteByHeight,
			LimitsHash:      accordLimitsHash(caseDigest, r.ID, "vote"),
		})
	}

	resPub, err := ReviewerNexumPublic(resolver)
	if err != nil {
		return nex.AccordSpec{}, nil, err
	}
	participants = append(participants, resPub)
	roles = append(roles, nex.AccordRoleGrant{
		ID:              "resolver-" + resolver.ID,
		Actor:           resPub.ID(),
		Scope:           canon.Scope,
		Permissions:     []nex.AccordPermission{nex.AccordPermitResolve},
		ExpiresAtHeight: resolveByHeight,
		LimitsHash:      accordLimitsHash(caseDigest, resolver.ID, "resolve"),
	})

	options := make([]nex.AccordOption, 0, 3)
	commitments := make(map[string]string, 3)
	for _, v := range DecisionVerdicts() {
		binding := nex.OptionBinding{
			Kind:           nex.BindingDisposition,
			Disposition:    v.NexumDisposition(),
			ActionHash:     DispositionActionHash(canon.CaseID, canon.HandoffDigest, canon.Artifact.SHA256, v),
			ParametersHash: caseDigest,
		}
		options = append(options, nex.AccordOption{
			ID:       string(v),
			Title:    verdictTitle(v),
			Priority: v.Priority(),
			Binding:  binding,
		})
		commitments[string(v)] = binding.Commitment()
	}

	rules := canon.Rules
	spec := nex.AccordSpec{
		Version:         nex.AccordVersion,
		Nonce:           canon.CaseID,
		Purpose:         canon.Summary,
		Scope:           canon.Scope,
		PolicyHash:      caseDigest,
		Participants:    participants,
		Roles:           roles,
		Options:         options,
		AllowProposals:  false,
		VoteByHeight:    voteByHeight,
		ResolveByHeight: resolveByHeight,
		Rules: nex.DecisionRules{
			BallotMode:                 nex.BallotSingleChoice,
			BallotPrivacy:              nex.BallotPrivacyPublic,
			MinParticipationCount:      rules.Quorum,
			MinParticipationWeight:     rules.MinParticipationWeight,
			MinApprovalCount:           rules.MinWinningVotes,
			MinApprovalWeight:          rules.MinWinningWeight,
			Veto:                       nex.VetoPolicy{Mode: nex.VetoDisabled},
			TieBreak:                   mapTieBreakToNexum(rules.TieBreak),
			RequireIndependentResolver: true,
		},
		MaxEvents: maxEvents,
	}

	if err := spec.Validate(); err != nil {
		return nex.AccordSpec{}, nil, fmt.Errorf("%w: nexum accord spec validation failed: %v", ErrAccordMismatch, err)
	}
	return spec, commitments, nil
}

// BuildSignedAccordBundle constructs a complete, offline-verifiable public-ballot
// Nexum v3.3.0 AccordBundle for c using Ed25519-only panel keys and an
// independent resolver Ed25519 key. If any panel reviewer or the resolver pins
// an explicit EncryptionKey, use BuildSignedAccordBundleWithIdentities with
// independently generated nex.Identity keypairs instead.
func BuildSignedAccordBundle(
	c AppealCase,
	votes []SignedVote,
	evaluatedAt time.Time,
	panelKeys map[string]ed25519.PrivateKey,
	resolverPriv ed25519.PrivateKey,
) (nex.AccordBundle, string, nex.AccordView, error) {
	if err := ValidateCase(c); err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, err
	}
	canon := canonicalizeCase(c)
	if canon.Resolver == nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: case.resolver is required to build a signed nexum accord bundle", ErrAccordMismatch)
	}
	if canon.Resolver.EncryptionKey != "" {
		return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: resolver pins encryption_key; use BuildSignedAccordBundleWithIdentities", ErrAccordMismatch)
	}
	panelByID := make(map[string]Reviewer, len(canon.Panel))
	for _, r := range canon.Panel {
		panelByID[r.ID] = r
	}

	panelIDs := make(map[string]nex.Identity, len(votes))
	for _, v := range votes {
		if r, ok := panelByID[v.ReviewerID]; ok && r.EncryptionKey != "" {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: reviewer %q pins encryption_key; use BuildSignedAccordBundleWithIdentities", ErrAccordMismatch, v.ReviewerID)
		}
		priv, ok := panelKeys[v.ReviewerID]
		if !ok {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: missing private key for reviewer %q", ErrAccordMismatch, v.ReviewerID)
		}
		id, err := publicBallotAccordSigner(priv)
		if err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, err
		}
		panelIDs[v.ReviewerID] = id
	}

	resID, err := publicBallotAccordSigner(resolverPriv)
	if err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, err
	}
	return BuildSignedAccordBundleWithIdentities(canon, votes, evaluatedAt, panelIDs, resID)
}

// BuildSignedAccordBundleWithIdentities constructs a complete, offline-verifiable
// Nexum v3.3.0 AccordBundle using caller-supplied nex.Identity keypairs (for
// example, independently generated via nex.NewIdentity() with pinned EncryptionKey).
func BuildSignedAccordBundleWithIdentities(
	c AppealCase,
	votes []SignedVote,
	evaluatedAt time.Time,
	panelIdentities map[string]nex.Identity,
	resolverIdentity nex.Identity,
) (nex.AccordBundle, string, nex.AccordView, error) {
	if err := ValidateCase(c); err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, err
	}
	canon := canonicalizeCase(c)
	if canon.Resolver == nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: case.resolver is required to build a signed nexum accord bundle", ErrAccordMismatch)
	}
	resPub, err := resolverIdentity.Public()
	if err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: invalid resolver identity: %v", ErrInvalidSignature, err)
	}
	expectedResPub, err := ReviewerNexumPublic(*canon.Resolver)
	if err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, err
	}
	if resPub.ID() != expectedResPub.ID() {
		return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: resolver identity does not match case.resolver public keys", ErrInvalidSignature)
	}

	caseDigest, err := CaseDigest(canon)
	if err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, err
	}
	spec, _, err := buildAccordSpecCanonical(canon, caseDigest)
	if err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, err
	}
	acc, err := nex.NewAccord(spec)
	if err != nil {
		return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: %v", ErrAccordMismatch, err)
	}

	sortedVotes := slices.Clone(votes)
	slices.SortFunc(sortedVotes, func(a, b SignedVote) int {
		return strings.Compare(a.ReviewerID, b.ReviewerID)
	})

	for i, v := range sortedVotes {
		id, ok := panelIdentities[v.ReviewerID]
		if !ok {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: missing identity for reviewer %q", ErrAccordMismatch, v.ReviewerID)
		}
		pub, err := id.Public()
		if err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: invalid identity for reviewer %q: %v", ErrInvalidSignature, v.ReviewerID, err)
		}
		height := uint64(i + 1)
		cmd := acc.Prepare(pub.ID(), "voter-"+v.ReviewerID, canon.Scope, "vote", fmt.Sprintf("vote-%s", v.ReviewerID), height)
		optionID := string(v.Verdict)
		pos := nex.BallotApprove
		if v.Verdict == VerdictAbstain {
			optionID = string(VerdictUphold)
			pos = nex.BallotAbstain
		}
		cmd.Vote = &nex.VotePayload{
			OptionID:      optionID,
			Position:      pos,
			RationaleHash: RationaleDigest(v.Rationale),
		}
		sig, err := nex.SignAccordCommand(id, cmd)
		if err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: sign vote command: %v", ErrAccordMismatch, err)
		}
		if _, err := acc.Apply(cmd, sig, height); err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: apply vote command: %v", ErrAccordMismatch, err)
		}
	}

	if !evaluatedAt.UTC().Before(canon.ExpiresAt) {
		height := spec.ResolveByHeight
		cmd := acc.Prepare(resPub.ID(), "resolver-"+canon.Resolver.ID, canon.Scope, "expire", "expire-"+canon.CaseID, height)
		cmd.Expire = &nex.ExpirePayload{
			ReasonHash: domainHashBytes(domainExpireReason, []byte(caseDigest+"|deadline_expired")),
		}
		sig, err := nex.SignAccordCommand(resolverIdentity, cmd)
		if err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: sign expire command: %v", ErrAccordMismatch, err)
		}
		if _, err := acc.Apply(cmd, sig, height); err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: apply expire command: %v", ErrAccordMismatch, err)
		}
	} else {
		height := spec.VoteByHeight
		cmd := acc.Prepare(resPub.ID(), "resolver-"+canon.Resolver.ID, canon.Scope, "resolve", "resolve-"+canon.CaseID, height)
		cmd.Resolve = &nex.ResolvePayload{
			ReasonHash: domainHashBytes(domainResolveReason, []byte(caseDigest+"|resolve")),
		}
		sig, err := nex.SignAccordCommand(resolverIdentity, cmd)
		if err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: sign resolve command: %v", ErrAccordMismatch, err)
		}
		if _, err := acc.Apply(cmd, sig, height); err != nil {
			return nex.AccordBundle{}, "", nex.AccordView{}, fmt.Errorf("%w: apply resolve command: %v", ErrAccordMismatch, err)
		}
	}

	view := acc.View()
	return acc.Bundle(), view.Head, view, nil
}

func evaluateAccordProof(
	canon AppealCase,
	caseDigest string,
	bundle DecisionBundle,
	accordBundle *nex.AccordBundle,
	accordHead string,
) (*AccordProof, error) {
	expectedSpec, commitments, err := buildAccordSpecCanonical(canon, caseDigest)
	if err != nil {
		return nil, err
	}
	if _, err := nex.NewAccord(expectedSpec); err != nil {
		return nil, fmt.Errorf("%w: nexum accord init failed: %v", ErrAccordMismatch, err)
	}
	expectedAccordID := expectedSpec.ID()

	if accordBundle == nil {
		if accordHead != "" {
			return nil, fmt.Errorf("%w: orphan accord_head %q provided without accord_bundle", ErrAccordMismatch, accordHead)
		}
		return &AccordProof{
			AccordID:               expectedAccordID,
			DispositionCommitments: commitments,
			BundleVerified:         false,
			DispositionAuthorized:  false,
		}, nil
	}

	if canon.Resolver == nil {
		return nil, fmt.Errorf("%w: case.resolver must be pinned when an accord_bundle is supplied", ErrAccordMismatch)
	}
	if accordBundle.Spec.ID() != expectedAccordID {
		return nil, fmt.Errorf("%w: accord_bundle spec id %s does not match canonical appeal accord spec %s",
			ErrAccordMismatch, accordBundle.Spec.ID(), expectedAccordID)
	}

	head := strings.ToLower(accordHead)
	if head == "" {
		if len(accordBundle.Events) > 0 {
			head = accordBundle.Events[len(accordBundle.Events)-1].ReceiptHash
		} else {
			head = expectedAccordID
		}
	}

	view, err := nex.VerifyAccordBundle(*accordBundle, expectedAccordID, head)
	if err != nil {
		return nil, fmt.Errorf("%w: nex.VerifyAccordBundle failed: %v", ErrAccordMismatch, err)
	}
	if view.Outcome == nil {
		return nil, fmt.Errorf("%w: accord_bundle is not in a terminal resolved/expired phase (%s)", ErrAccordMismatch, view.Phase)
	}

	// Verify exact 1-to-1 vote correspondence between appeal votes and Accord votes.
	if len(view.Votes) != len(bundle.Votes) {
		return nil, fmt.Errorf("%w: accord vote count %d does not match appeal vote count %d",
			ErrAccordMismatch, len(view.Votes), len(bundle.Votes))
	}

	actorToReviewer := make(map[string]string, len(canon.Panel))
	for _, r := range canon.Panel {
		pub, err := ReviewerNexumPublic(r)
		if err != nil {
			return nil, err
		}
		actorToReviewer[pub.ID()] = r.ID
	}

	accordVoteByReviewer := make(map[string]nex.RecordedVote, len(view.Votes))
	for _, rv := range view.Votes {
		reviewerID, ok := actorToReviewer[rv.Actor]
		if !ok {
			return nil, fmt.Errorf("%w: accord vote actor %s is not on the independent panel", ErrAccordMismatch, rv.Actor)
		}
		if _, dup := accordVoteByReviewer[reviewerID]; dup {
			return nil, fmt.Errorf("%w: duplicate accord vote for reviewer %q", ErrAccordMismatch, reviewerID)
		}
		accordVoteByReviewer[reviewerID] = rv
	}

	for _, v := range bundle.Votes {
		rv, ok := accordVoteByReviewer[v.ReviewerID]
		if !ok {
			return nil, fmt.Errorf("%w: appeal vote from %q missing from accord bundle", ErrAccordMismatch, v.ReviewerID)
		}
		if rv.RationaleHash != v.RationaleDigest {
			return nil, fmt.Errorf("%w: rationale hash mismatch in accord for reviewer %q", ErrAccordMismatch, v.ReviewerID)
		}
		if v.Verdict == VerdictAbstain {
			if rv.Position != nex.BallotAbstain {
				return nil, fmt.Errorf("%w: expected abstain position in accord for %q, got %q", ErrAccordMismatch, v.ReviewerID, rv.Position)
			}
		} else {
			if rv.Position != nex.BallotApprove || rv.OptionID != string(v.Verdict) {
				return nil, fmt.Errorf("%w: accord vote (%s, %s) does not match appeal verdict %q for %q",
					ErrAccordMismatch, rv.OptionID, rv.Position, v.Verdict, v.ReviewerID)
			}
		}
	}

	if string(view.Phase) != string(bundle.Outcome) {
		return nil, fmt.Errorf("%w: accord phase %q does not match appeal outcome %q", ErrAccordMismatch, view.Phase, bundle.Outcome)
	}

	dispositionAuthorized := false
	switch bundle.Outcome {
	case OutcomeDecided:
		if view.Outcome.WinningOptionID != string(bundle.WinningVerdict) {
			return nil, fmt.Errorf("%w: accord winner %q does not match appeal winner %q",
				ErrAccordMismatch, view.Outcome.WinningOptionID, bundle.WinningVerdict)
		}
		actionHash := DispositionActionHash(canon.CaseID, canon.HandoffDigest, canon.Artifact.SHA256, bundle.WinningVerdict)
		if _, err := nex.AuthorizeDispositionFromAccord(
			*accordBundle,
			expectedAccordID,
			head,
			bundle.WinningVerdict.NexumDisposition(),
			actionHash,
			caseDigest,
		); err != nil {
			return nil, fmt.Errorf("%w: nex.AuthorizeDispositionFromAccord failed: %v", ErrAccordMismatch, err)
		}
		dispositionAuthorized = true

	case OutcomeDeadlocked:
		if string(view.Outcome.DeadlockReason) != string(bundle.DeadlockReason) {
			return nil, fmt.Errorf("%w: accord deadlock reason %q does not match %q",
				ErrAccordMismatch, view.Outcome.DeadlockReason, bundle.DeadlockReason)
		}
		expectedTied := make([]string, len(bundle.TiedVerdicts))
		for i, tv := range bundle.TiedVerdicts {
			expectedTied[i] = string(tv)
		}
		if !slices.Equal(view.Outcome.TiedOptionIDs, expectedTied) {
			return nil, fmt.Errorf("%w: accord tied options %v do not match %v",
				ErrAccordMismatch, view.Outcome.TiedOptionIDs, expectedTied)
		}

	case OutcomeExpired:
		if view.Phase != nex.AccordPhaseExpired {
			return nil, fmt.Errorf("%w: expected expired accord phase, got %q", ErrAccordMismatch, view.Phase)
		}
	}

	copied := *accordBundle
	return &AccordProof{
		AccordID:               expectedAccordID,
		AccordHead:             head,
		Phase:                  string(view.Phase),
		WinningOptionID:        view.Outcome.WinningOptionID,
		WinningCommitment:      view.Outcome.WinningCommitment,
		OutcomeHash:            view.Outcome.Hash(),
		DispositionCommitments: commitments,
		BundleVerified:         true,
		DispositionAuthorized:  dispositionAuthorized,
		Bundle:                 &copied,
	}, nil
}
