package arbiter_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/WillBeebe/arbiter"
	"github.com/WillBeebe/nexum/v3/nex"
)

type testFixture struct {
	Case         arbiter.AppealCase
	CaseDigest   string
	PanelKeys    map[string]ed25519.PrivateKey
	ExcludedKeys map[string]ed25519.PrivateKey
	ResolverPriv ed25519.PrivateKey
	OpenedAt     time.Time
	EvaluatedAt  time.Time
}

func deterministicKey(label string) (ed25519.PrivateKey, string) {
	sum := sha256.Sum256([]byte("arbiter/unit-test-key/v1:" + label))
	priv := ed25519.NewKeyFromSeed(sum[:])
	pub := priv.Public().(ed25519.PublicKey)
	return priv, hex.EncodeToString(pub)
}

func newTestFixture(t *testing.T, panelCount int, quorum, minWin uint64, tieBreak arbiter.TieBreakPolicy) testFixture {
	t.Helper()
	authorPriv, authorPub := deterministicKey("author")
	origRevPriv, origRevPub := deterministicKey("orig-rev")
	interestPriv, interestPub := deterministicKey("interest")
	resPriv, resPub := deterministicKey("resolver")

	opened := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	voteDeadline := opened.Add(2 * time.Hour)
	expiresAt := opened.Add(3 * time.Hour)
	evaluatedAt := opened.Add(2*time.Hour + 10*time.Minute)

	panel := make([]arbiter.Reviewer, 0, panelCount)
	panelKeys := make(map[string]ed25519.PrivateKey, panelCount)
	for i := 0; i < panelCount; i++ {
		id := "panel-" + string(rune('a'+i))
		priv, pub := deterministicKey("panel-" + id)
		panel = append(panel, arbiter.Reviewer{
			ID:        id,
			PublicKey: pub,
			Weight:    1,
		})
		panelKeys[id] = priv
	}

	c := arbiter.AppealCase{
		CaseID:        "appeal-test-001",
		HandoffID:     "handoff-101",
		TaskID:        "task-build-pkg",
		Scope:         "handoff.appeal",
		Summary:       "Dispute over completeness of handoff verification artifact",
		DisputeClaim:  "Delivered artifact failed reproducibility check cited in ev-repro.",
		HandoffDigest: arbiter.SHA256Hex([]byte("test-handoff-101")),
		Artifact: arbiter.ArtifactRef{
			Name:      "artifact.tar.gz",
			URI:       "artifact://handoff-101/artifact.tar.gz",
			MediaType: "application/gzip",
			SHA256:    arbiter.SHA256Hex([]byte("contested-artifact-bytes")),
		},
		Evidence: []arbiter.EvidenceItem{
			{
				ID:          "ev-handoff",
				Kind:        "handoff_receipt",
				SubmittedBy: "author-1",
				Summary:     "Signed handoff receipt from initial worker.",
				SHA256:      arbiter.SHA256Hex([]byte("evidence-handoff")),
			},
			{
				ID:          "ev-repro",
				Kind:        "reproduction_report",
				SubmittedBy: "interested-1",
				Summary:     "Independent rebuild log highlighting checksum mismatch.",
				SHA256:      arbiter.SHA256Hex([]byte("evidence-repro")),
			},
		},
		Excluded: arbiter.ExcludedParties{
			Author:            arbiter.PartyRef{ID: "author-1", Role: "author", PublicKey: authorPub},
			OriginalReviewers: []arbiter.PartyRef{{ID: "orig-rev-1", Role: "original_reviewer", PublicKey: origRevPub}},
			InterestedParties: []arbiter.PartyRef{{ID: "interested-1", Role: "appellant", PublicKey: interestPub}},
		},
		Panel:    panel,
		Resolver: &arbiter.Reviewer{ID: "clerk-1", PublicKey: resPub},
		Rules: arbiter.Rules{
			Quorum:          quorum,
			MinWinningVotes: minWin,
			TieBreak:        tieBreak,
		},
		OpenedAt:     opened,
		VoteDeadline: voteDeadline,
		ExpiresAt:    expiresAt,
	}

	cd, err := arbiter.CaseDigest(c)
	if err != nil {
		t.Fatalf("CaseDigest: %v", err)
	}

	return testFixture{
		Case:       c,
		CaseDigest: cd,
		PanelKeys:  panelKeys,
		ExcludedKeys: map[string]ed25519.PrivateKey{
			"author-1":     authorPriv,
			"orig-rev-1":   origRevPriv,
			"interested-1": interestPriv,
		},
		ResolverPriv: resPriv,
		OpenedAt:     opened,
		EvaluatedAt:  evaluatedAt,
	}
}

func signVoteHelper(t *testing.T, f testFixture, reviewerID string, verdict arbiter.Verdict, rationale string, cited []string, offset time.Duration) arbiter.SignedVote {
	t.Helper()
	priv, ok := f.PanelKeys[reviewerID]
	if !ok {
		t.Fatalf("no key for reviewer %q", reviewerID)
	}
	v, err := arbiter.SignVote(priv, arbiter.SignedVote{
		ReviewerID:       reviewerID,
		CaseID:           f.Case.CaseID,
		CaseDigest:       f.CaseDigest,
		Verdict:          verdict,
		Rationale:        rationale,
		CitedEvidenceIDs: cited,
		CastAt:           f.OpenedAt.Add(offset),
	})
	if err != nil {
		t.Fatalf("SignVote(%s): %v", reviewerID, err)
	}
	return v
}

func TestAdjudicateDecidedWithDissentAndAccord(t *testing.T) {
	f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)
	votes := []arbiter.SignedVote{
		signVoteHelper(t, f, "panel-a", arbiter.VerdictRemand, "Checksum mismatch confirmed in ev-repro; remand for rework.", []string{"ev-repro"}, 10*time.Minute),
		signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Repro evidence requires targeted remediation.", []string{"ev-repro"}, 20*time.Minute),
		signVoteHelper(t, f, "panel-c", arbiter.VerdictUphold, "Dissent: ev-handoff satisfied original checks.", []string{"ev-handoff"}, 30*time.Minute),
	}

	accBundle, accHead, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, f.EvaluatedAt, f.PanelKeys, f.ResolverPriv)
	if err != nil {
		t.Fatalf("BuildSignedAccordBundle: %v", err)
	}

	bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:         f.Case,
		Votes:        votes,
		EvaluatedAt:  f.EvaluatedAt,
		AccordBundle: &accBundle,
		AccordHead:   accHead,
	})
	if err != nil {
		t.Fatalf("Adjudicate: %v", err)
	}

	signed, err := arbiter.SignDecisionBundle(bundle, "clerk-1", f.ResolverPriv)
	if err != nil {
		t.Fatalf("SignDecisionBundle: %v", err)
	}

	if signed.Outcome != arbiter.OutcomeDecided {
		t.Fatalf("outcome = %q, want decided", signed.Outcome)
	}
	if signed.WinningVerdict != arbiter.VerdictRemand {
		t.Fatalf("winning_verdict = %q, want remand_for_rework", signed.WinningVerdict)
	}
	if signed.NexumDisposition != "remediate" {
		t.Fatalf("nexum_disposition = %q, want remediate", signed.NexumDisposition)
	}
	if signed.EffectsPolicy != arbiter.EffectsPolicyNone {
		t.Fatalf("effects_policy = %q, want none", signed.EffectsPolicy)
	}
	if len(signed.Dissents) != 1 || signed.Dissents[0].ReviewerID != "panel-c" || signed.Dissents[0].Verdict != arbiter.VerdictUphold {
		t.Fatalf("unexpected dissents: %+v", signed.Dissents)
	}
	if signed.Accord == nil || !signed.Accord.BundleVerified || !signed.Accord.DispositionAuthorized {
		t.Fatalf("expected verified and disposition-authorized accord proof, got %+v", signed.Accord)
	}
	if err := arbiter.VerifyBundle(signed); err != nil {
		t.Fatalf("VerifyBundle failed: %v", err)
	}
}

func TestAdjudicatePureWithoutAccordBundle(t *testing.T) {
	f := newTestFixture(t, 3, 2, 2, arbiter.TieBreakDeadlock)
	f.Case.Resolver = nil
	var err error
	f.CaseDigest, err = arbiter.CaseDigest(f.Case)
	if err != nil {
		t.Fatalf("CaseDigest: %v", err)
	}
	votes := []arbiter.SignedVote{
		signVoteHelper(t, f, "panel-a", arbiter.VerdictReject, "Artifact invalid.", []string{"ev-repro"}, 10*time.Minute),
		signVoteHelper(t, f, "panel-b", arbiter.VerdictReject, "Confirmed defect.", []string{"ev-repro"}, 15*time.Minute),
	}

	bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:        f.Case,
		Votes:       votes,
		EvaluatedAt: f.EvaluatedAt,
	})
	if err != nil {
		t.Fatalf("Adjudicate: %v", err)
	}
	if bundle.Outcome != arbiter.OutcomeDecided || bundle.WinningVerdict != arbiter.VerdictReject {
		t.Fatalf("got (%s, %s), want (decided, reject_handoff)", bundle.Outcome, bundle.WinningVerdict)
	}
	if bundle.Accord == nil || bundle.Accord.AccordID == "" || bundle.Accord.BundleVerified {
		t.Fatalf("expected compiled AccordSpec ID without bundle verification, got %+v", bundle.Accord)
	}
	if err := arbiter.VerifyBundle(bundle); err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
}

func TestAdjudicateOrderIndependence(t *testing.T) {
	f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)
	votes := []arbiter.SignedVote{
		signVoteHelper(t, f, "panel-a", arbiter.VerdictUphold, "Handoff valid.", []string{"ev-handoff"}, 10*time.Minute),
		signVoteHelper(t, f, "panel-b", arbiter.VerdictUphold, "Checks pass.", []string{"ev-handoff"}, 20*time.Minute),
		signVoteHelper(t, f, "panel-c", arbiter.VerdictReject, "Dissenting rejection.", []string{"ev-repro"}, 30*time.Minute),
	}

	b1, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:        f.Case,
		Votes:       votes,
		EvaluatedAt: f.EvaluatedAt,
	})
	if err != nil {
		t.Fatalf("Adjudicate 1: %v", err)
	}

	reorderedCase := f.Case
	reorderedCase.Evidence = slices.Clone(f.Case.Evidence)
	slices.Reverse(reorderedCase.Evidence)
	reorderedCase.Panel = slices.Clone(f.Case.Panel)
	slices.Reverse(reorderedCase.Panel)
	reorderedVotes := slices.Clone(votes)
	slices.Reverse(reorderedVotes)

	b2, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:        reorderedCase,
		Votes:       reorderedVotes,
		EvaluatedAt: f.EvaluatedAt,
	})
	if err != nil {
		t.Fatalf("Adjudicate 2: %v", err)
	}

	if b1.CaseDigest != b2.CaseDigest || b1.BundleDigest != b2.BundleDigest {
		t.Fatalf("order dependence detected: digests (%s,%s) != (%s,%s)", b1.CaseDigest, b1.BundleDigest, b2.CaseDigest, b2.BundleDigest)
	}
}

func TestAdjudicateTieBreakPolicies(t *testing.T) {
	tests := []struct {
		name        string
		policy      arbiter.TieBreakPolicy
		wantOutcome arbiter.OutcomeStatus
		wantVerdict arbiter.Verdict
		wantReason  arbiter.DeadlockReason
		wantDiss    int
	}{
		{
			name:        "deadlock",
			policy:      arbiter.TieBreakDeadlock,
			wantOutcome: arbiter.OutcomeDeadlocked,
			wantReason:  arbiter.DeadlockUnbrokenTie,
		},
		{
			name:        "priority",
			policy:      arbiter.TieBreakPriority,
			wantOutcome: arbiter.OutcomeDecided,
			wantVerdict: arbiter.VerdictRemand, // priority 2 < uphold priority 3
			wantDiss:    2,
		},
		{
			name:        "lexicographic",
			policy:      arbiter.TieBreakLexicographic,
			wantOutcome: arbiter.OutcomeDecided,
			wantVerdict: arbiter.VerdictRemand, // "remand_for_rework" < "uphold_handoff"
			wantDiss:    2,
		},
		{
			name:        "fewest_dissents",
			policy:      arbiter.TieBreakFewestDissents,
			wantOutcome: arbiter.OutcomeDeadlocked,
			wantReason:  arbiter.DeadlockUnbrokenTie,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixture(t, 4, 4, 2, tc.policy)
			votes := []arbiter.SignedVote{
				signVoteHelper(t, f, "panel-a", arbiter.VerdictRemand, "Remand A.", []string{"ev-repro"}, 10*time.Minute),
				signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Remand B.", []string{"ev-repro"}, 15*time.Minute),
				signVoteHelper(t, f, "panel-c", arbiter.VerdictUphold, "Uphold C.", []string{"ev-handoff"}, 20*time.Minute),
				signVoteHelper(t, f, "panel-d", arbiter.VerdictUphold, "Uphold D.", []string{"ev-handoff"}, 25*time.Minute),
			}
			accBundle, accHead, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, f.EvaluatedAt, f.PanelKeys, f.ResolverPriv)
			if err != nil {
				t.Fatalf("BuildSignedAccordBundle: %v", err)
			}
			bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
				Case:         f.Case,
				Votes:        votes,
				EvaluatedAt:  f.EvaluatedAt,
				AccordBundle: &accBundle,
				AccordHead:   accHead,
			})
			if err != nil {
				t.Fatalf("Adjudicate: %v", err)
			}
			if bundle.Outcome != tc.wantOutcome || bundle.WinningVerdict != tc.wantVerdict || bundle.DeadlockReason != tc.wantReason {
				t.Fatalf("got (%s, %s, %s), want (%s, %s, %s)",
					bundle.Outcome, bundle.WinningVerdict, bundle.DeadlockReason,
					tc.wantOutcome, tc.wantVerdict, tc.wantReason)
			}
			if len(bundle.Dissents) != tc.wantDiss {
				t.Fatalf("dissents = %d, want %d", len(bundle.Dissents), tc.wantDiss)
			}
			if err := arbiter.VerifyBundle(bundle); err != nil {
				t.Fatalf("VerifyBundle: %v", err)
			}
		})
	}
}

func TestAdjudicateQuorumAndAbstention(t *testing.T) {
	t.Run("quorum_not_met", func(t *testing.T) {
		f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)
		votes := []arbiter.SignedVote{
			signVoteHelper(t, f, "panel-a", arbiter.VerdictReject, "Reject.", []string{"ev-repro"}, 10*time.Minute),
			signVoteHelper(t, f, "panel-b", arbiter.VerdictReject, "Reject.", []string{"ev-repro"}, 20*time.Minute),
		}
		accBundle, accHead, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, f.EvaluatedAt, f.PanelKeys, f.ResolverPriv)
		if err != nil {
			t.Fatalf("BuildSignedAccordBundle: %v", err)
		}
		bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
			Case:         f.Case,
			Votes:        votes,
			EvaluatedAt:  f.EvaluatedAt,
			AccordBundle: &accBundle,
			AccordHead:   accHead,
		})
		if err != nil {
			t.Fatalf("Adjudicate: %v", err)
		}
		if bundle.Outcome != arbiter.OutcomeDeadlocked || bundle.DeadlockReason != arbiter.DeadlockQuorumNotMet {
			t.Fatalf("got (%s, %s), want (deadlocked, quorum_not_met)", bundle.Outcome, bundle.DeadlockReason)
		}
		if err := arbiter.VerifyBundle(bundle); err != nil {
			t.Fatalf("VerifyBundle: %v", err)
		}
	})

	t.Run("abstain_counts_toward_quorum", func(t *testing.T) {
		f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)
		votes := []arbiter.SignedVote{
			signVoteHelper(t, f, "panel-a", arbiter.VerdictReject, "Reject A.", []string{"ev-repro"}, 10*time.Minute),
			signVoteHelper(t, f, "panel-b", arbiter.VerdictReject, "Reject B.", []string{"ev-repro"}, 15*time.Minute),
			signVoteHelper(t, f, "panel-c", arbiter.VerdictAbstain, "Abstaining due to insufficient domain context.", []string{"ev-handoff"}, 20*time.Minute),
		}
		accBundle, accHead, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, f.EvaluatedAt, f.PanelKeys, f.ResolverPriv)
		if err != nil {
			t.Fatalf("BuildSignedAccordBundle: %v", err)
		}
		bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
			Case:         f.Case,
			Votes:        votes,
			EvaluatedAt:  f.EvaluatedAt,
			AccordBundle: &accBundle,
			AccordHead:   accHead,
		})
		if err != nil {
			t.Fatalf("Adjudicate: %v", err)
		}
		if bundle.Outcome != arbiter.OutcomeDecided || bundle.WinningVerdict != arbiter.VerdictReject || bundle.AbstainCount != 1 {
			t.Fatalf("unexpected abstain outcome: %+v", bundle)
		}
		if err := arbiter.VerifyBundle(bundle); err != nil {
			t.Fatalf("VerifyBundle: %v", err)
		}
	})

	t.Run("all_abstain_no_threshold", func(t *testing.T) {
		f := newTestFixture(t, 2, 2, 1, arbiter.TieBreakDeadlock)
		votes := []arbiter.SignedVote{
			signVoteHelper(t, f, "panel-a", arbiter.VerdictAbstain, "Abstain A.", []string{"ev-handoff"}, 10*time.Minute),
			signVoteHelper(t, f, "panel-b", arbiter.VerdictAbstain, "Abstain B.", []string{"ev-handoff"}, 15*time.Minute),
		}
		accBundle, accHead, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, f.EvaluatedAt, f.PanelKeys, f.ResolverPriv)
		if err != nil {
			t.Fatalf("BuildSignedAccordBundle: %v", err)
		}
		bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
			Case:         f.Case,
			Votes:        votes,
			EvaluatedAt:  f.EvaluatedAt,
			AccordBundle: &accBundle,
			AccordHead:   accHead,
		})
		if err != nil {
			t.Fatalf("Adjudicate: %v", err)
		}
		if bundle.Outcome != arbiter.OutcomeDeadlocked || bundle.DeadlockReason != arbiter.DeadlockNoThresholdMet {
			t.Fatalf("got (%s, %s), want (deadlocked, no_option_met_threshold)", bundle.Outcome, bundle.DeadlockReason)
		}
		if err := arbiter.VerifyBundle(bundle); err != nil {
			t.Fatalf("VerifyBundle: %v", err)
		}
	})
}

func TestAdjudicateDeterministicExpiry(t *testing.T) {
	f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)
	votes := []arbiter.SignedVote{
		signVoteHelper(t, f, "panel-a", arbiter.VerdictRemand, "Remand before deadline.", []string{"ev-repro"}, 20*time.Minute),
	}
	evalAtExpiry := f.Case.ExpiresAt
	accBundle, accHead, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, evalAtExpiry, f.PanelKeys, f.ResolverPriv)
	if err != nil {
		t.Fatalf("BuildSignedAccordBundle: %v", err)
	}
	bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:         f.Case,
		Votes:        votes,
		EvaluatedAt:  evalAtExpiry,
		AccordBundle: &accBundle,
		AccordHead:   accHead,
	})
	if err != nil {
		t.Fatalf("Adjudicate: %v", err)
	}
	if bundle.Outcome != arbiter.OutcomeExpired || bundle.ExpiryReason != "deadline_expired" {
		t.Fatalf("got (%s, %s), want (expired, deadline_expired)", bundle.Outcome, bundle.ExpiryReason)
	}
	if len(bundle.Votes) != 1 || bundle.Votes[0].Rationale == "" {
		t.Fatalf("expected cast votes and rationale preserved on expiry")
	}
	if err := arbiter.VerifyBundle(bundle); err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
}

func TestRejectExcludedPartiesOnPanel(t *testing.T) {
	base := newTestFixture(t, 3, 2, 2, arbiter.TieBreakDeadlock)

	cases := []struct {
		name    string
		mutate  func(c *arbiter.AppealCase)
		wantErr error
	}{
		{
			name:    "author_id_on_panel",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[0].ID = "author-1" },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "author_case_insensitive_id",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[0].ID = "AUTHOR-1" },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "author_key_aliased_on_panel",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[0].PublicKey = c.Excluded.Author.PublicKey },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "original_reviewer_id_on_panel",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[1].ID = "orig-rev-1" },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "original_reviewer_key_aliased",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[1].PublicKey = c.Excluded.OriginalReviewers[0].PublicKey },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "interested_party_id_on_panel",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[2].ID = "interested-1" },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "interested_party_key_aliased",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[2].PublicKey = c.Excluded.InterestedParties[0].PublicKey },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "resolver_is_panel_member",
			mutate:  func(c *arbiter.AppealCase) { c.Resolver.PublicKey = c.Panel[0].PublicKey },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "resolver_is_excluded_author",
			mutate:  func(c *arbiter.AppealCase) { c.Resolver.ID = "author-1" },
			wantErr: arbiter.ErrPanelConflict,
		},
		{
			name:    "duplicate_panel_id",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[1].ID = c.Panel[0].ID },
			wantErr: arbiter.ErrDuplicatePanelMember,
		},
		{
			name:    "duplicate_panel_key",
			mutate:  func(c *arbiter.AppealCase) { c.Panel[1].PublicKey = c.Panel[0].PublicKey },
			wantErr: arbiter.ErrDuplicatePanelMember,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base.Case
			c.Panel = slices.Clone(base.Case.Panel)
			res := *base.Case.Resolver
			c.Resolver = &res
			tc.mutate(&c)
			err := arbiter.ValidateCase(c)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateCase error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestRejectInvalidDigestsAndBinding(t *testing.T) {
	f := newTestFixture(t, 3, 2, 2, arbiter.TieBreakDeadlock)

	t.Run("bad_artifact_digest", func(t *testing.T) {
		c := f.Case
		c.Artifact.SHA256 = "not-a-sha256"
		if err := arbiter.ValidateCase(c); !errors.Is(err, arbiter.ErrInvalidDigest) {
			t.Fatalf("got %v, want ErrInvalidDigest", err)
		}
	})

	t.Run("bad_evidence_digest", func(t *testing.T) {
		c := f.Case
		c.Evidence = slices.Clone(f.Case.Evidence)
		c.Evidence[0].SHA256 = "deadbeef"
		if err := arbiter.ValidateCase(c); !errors.Is(err, arbiter.ErrInvalidDigest) {
			t.Fatalf("got %v, want ErrInvalidDigest", err)
		}
	})

	t.Run("empty_evidence", func(t *testing.T) {
		c := f.Case
		c.Evidence = nil
		if err := arbiter.ValidateCase(c); !errors.Is(err, arbiter.ErrInvalidCase) {
			t.Fatalf("got %v, want ErrInvalidCase", err)
		}
	})

	t.Run("artifact_mutated_after_voting", func(t *testing.T) {
		v1 := signVoteHelper(t, f, "panel-a", arbiter.VerdictUphold, "Looks good.", []string{"ev-handoff"}, 10*time.Minute)
		mutatedCase := f.Case
		mutatedCase.Artifact.SHA256 = arbiter.SHA256Hex([]byte("swapped-artifact"))
		_, err := arbiter.Adjudicate(arbiter.AppealInput{
			Case:        mutatedCase,
			Votes:       []arbiter.SignedVote{v1},
			EvaluatedAt: f.EvaluatedAt,
		})
		if !errors.Is(err, arbiter.ErrCaseBindingMismatch) {
			t.Fatalf("got %v, want ErrCaseBindingMismatch", err)
		}
	})
}

func TestRejectInvalidVotesAndSignatures(t *testing.T) {
	f := newTestFixture(t, 3, 2, 2, arbiter.TieBreakDeadlock)
	validV1 := signVoteHelper(t, f, "panel-a", arbiter.VerdictRemand, "Remand A.", []string{"ev-repro"}, 10*time.Minute)

	t.Run("tampered_signature", func(t *testing.T) {
		bad := validV1
		bad.Signature = "00" + bad.Signature[2:]
		_, err := arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{bad}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("signed_by_wrong_key", func(t *testing.T) {
		wrong, err := arbiter.SignVote(f.PanelKeys["panel-b"], arbiter.SignedVote{
			ReviewerID:       "panel-a",
			CaseID:           f.Case.CaseID,
			CaseDigest:       f.CaseDigest,
			Verdict:          arbiter.VerdictRemand,
			Rationale:        "Forged vote.",
			CitedEvidenceIDs: []string{"ev-repro"},
			CastAt:           f.OpenedAt.Add(10 * time.Minute),
		})
		if err != nil {
			t.Fatalf("SignVote: %v", err)
		}
		_, err = arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{wrong}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("tampered_rationale_after_sign", func(t *testing.T) {
		bad := validV1
		bad.Rationale = "Silently altered rationale text."
		bad.RationaleDigest = arbiter.RationaleDigest(bad.Rationale)
		_, err := arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{bad}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("duplicate_vote_same_reviewer", func(t *testing.T) {
		v1Dup := signVoteHelper(t, f, "panel-a", arbiter.VerdictUphold, "Second conflicting vote.", []string{"ev-handoff"}, 15*time.Minute)
		_, err := arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{validV1, v1Dup}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrDuplicateVote) {
			t.Fatalf("got %v, want ErrDuplicateVote", err)
		}
	})

	t.Run("excluded_party_votes", func(t *testing.T) {
		vAuth, err := arbiter.SignVote(f.ExcludedKeys["author-1"], arbiter.SignedVote{
			ReviewerID: "author-1",
			CaseID:     f.Case.CaseID,
			CaseDigest: f.CaseDigest,
			Verdict:    arbiter.VerdictUphold,
			Rationale:  "I approve my own handoff.",
			CastAt:     f.OpenedAt.Add(10 * time.Minute),
		})
		if err != nil {
			t.Fatalf("SignVote: %v", err)
		}
		_, err = arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{vAuth}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrExcludedVoter) {
			t.Fatalf("got %v, want ErrExcludedVoter", err)
		}
	})

	t.Run("unknown_reviewer_votes", func(t *testing.T) {
		strangerPriv, _ := deterministicKey("stranger")
		vStr, err := arbiter.SignVote(strangerPriv, arbiter.SignedVote{
			ReviewerID: "stranger-1",
			CaseID:     f.Case.CaseID,
			CaseDigest: f.CaseDigest,
			Verdict:    arbiter.VerdictUphold,
			Rationale:  "Uninvited vote.",
			CastAt:     f.OpenedAt.Add(10 * time.Minute),
		})
		if err != nil {
			t.Fatalf("SignVote: %v", err)
		}
		_, err = arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{vStr}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrUnknownReviewer) {
			t.Fatalf("got %v, want ErrUnknownReviewer", err)
		}
	})

	t.Run("late_vote_past_deadline", func(t *testing.T) {
		late := signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Too late.", []string{"ev-repro"}, 2*time.Hour+time.Second)
		_, err := arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{late}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrVoteOutsideWindow) {
			t.Fatalf("got %v, want ErrVoteOutsideWindow", err)
		}
	})

	t.Run("vote_cast_after_evaluated_at", func(t *testing.T) {
		future := signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Cast after evaluation.", []string{"ev-repro"}, 30*time.Minute)
		_, err := arbiter.Adjudicate(arbiter.AppealInput{
			Case:        f.Case,
			Votes:       []arbiter.SignedVote{future},
			EvaluatedAt: f.OpenedAt.Add(15 * time.Minute),
		})
		if !errors.Is(err, arbiter.ErrVoteOutsideWindow) {
			t.Fatalf("got %v, want ErrVoteOutsideWindow", err)
		}
	})

	t.Run("unknown_evidence_cited", func(t *testing.T) {
		badEv := signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Citing phantom evidence.", []string{"ev-does-not-exist"}, 10*time.Minute)
		_, err := arbiter.Adjudicate(arbiter.AppealInput{Case: f.Case, Votes: []arbiter.SignedVote{badEv}, EvaluatedAt: f.EvaluatedAt})
		if !errors.Is(err, arbiter.ErrUnknownEvidence) {
			t.Fatalf("got %v, want ErrUnknownEvidence", err)
		}
	})
}

func TestVerifyBundleTamperDetection(t *testing.T) {
	f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)
	votes := []arbiter.SignedVote{
		signVoteHelper(t, f, "panel-a", arbiter.VerdictRemand, "Remand A.", []string{"ev-repro"}, 10*time.Minute),
		signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Remand B.", []string{"ev-repro"}, 20*time.Minute),
		signVoteHelper(t, f, "panel-c", arbiter.VerdictUphold, "Dissent C.", []string{"ev-handoff"}, 30*time.Minute),
	}
	accBundle, accHead, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, f.EvaluatedAt, f.PanelKeys, f.ResolverPriv)
	if err != nil {
		t.Fatalf("BuildSignedAccordBundle: %v", err)
	}
	bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:         f.Case,
		Votes:        votes,
		EvaluatedAt:  f.EvaluatedAt,
		AccordBundle: &accBundle,
		AccordHead:   accHead,
	})
	if err != nil {
		t.Fatalf("Adjudicate: %v", err)
	}
	signed, err := arbiter.SignDecisionBundle(bundle, "clerk-1", f.ResolverPriv)
	if err != nil {
		t.Fatalf("SignDecisionBundle: %v", err)
	}

	t.Run("drop_dissent", func(t *testing.T) {
		tampered := signed
		tampered.Dissents = nil
		if err := arbiter.VerifyBundle(tampered); !errors.Is(err, arbiter.ErrBundleVerification) {
			t.Fatalf("got %v, want ErrBundleVerification", err)
		}
	})

	t.Run("flip_verdict", func(t *testing.T) {
		tampered := signed
		tampered.WinningVerdict = arbiter.VerdictUphold
		if err := arbiter.VerifyBundle(tampered); !errors.Is(err, arbiter.ErrBundleVerification) {
			t.Fatalf("got %v, want ErrBundleVerification", err)
		}
	})

	t.Run("tamper_clerk_signature", func(t *testing.T) {
		tampered := signed
		cs := *signed.ClerkSignature
		cs.Signature = "ff" + cs.Signature[2:]
		tampered.ClerkSignature = &cs
		if err := arbiter.VerifyBundle(tampered); !errors.Is(err, arbiter.ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("panel_member_cannot_sign_as_clerk", func(t *testing.T) {
		if _, err := arbiter.SignDecisionBundle(bundle, "panel-a", f.PanelKeys["panel-a"]); !errors.Is(err, arbiter.ErrPanelConflict) {
			t.Fatalf("got %v, want ErrPanelConflict", err)
		}
	})

	t.Run("tampered_accord_bundle_event", func(t *testing.T) {
		tamperedAcc := accBundle
		tamperedAcc.Events = slices.Clone(accBundle.Events)
		tamperedAcc.Events[0].Signature = slices.Clone(accBundle.Events[0].Signature)
		tamperedAcc.Events[0].Signature[0] ^= 0xff
		_, err := arbiter.Adjudicate(arbiter.AppealInput{
			Case:         f.Case,
			Votes:        votes,
			EvaluatedAt:  f.EvaluatedAt,
			AccordBundle: &tamperedAcc,
			AccordHead:   accHead,
		})
		if !errors.Is(err, arbiter.ErrAccordMismatch) {
			t.Fatalf("got %v, want ErrAccordMismatch", err)
		}
	})
}

func TestClerkSignatureBindingAndPinning(t *testing.T) {
	// Test both with Case.Resolver == nil (proving ClerkID is cryptographically
	// bound in the Ed25519 signature itself) and with Case.Resolver != nil.
	f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)
	f.Case.Resolver = nil
	var err error
	f.CaseDigest, err = arbiter.CaseDigest(f.Case)
	if err != nil {
		t.Fatalf("CaseDigest: %v", err)
	}
	votes := []arbiter.SignedVote{
		signVoteHelper(t, f, "panel-a", arbiter.VerdictRemand, "Remand A.", []string{"ev-repro"}, 10*time.Minute),
		signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Remand B.", []string{"ev-repro"}, 20*time.Minute),
		signVoteHelper(t, f, "panel-c", arbiter.VerdictUphold, "Dissent C.", []string{"ev-handoff"}, 30*time.Minute),
	}
	bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:        f.Case,
		Votes:       votes,
		EvaluatedAt: f.EvaluatedAt,
	})
	if err != nil {
		t.Fatalf("Adjudicate: %v", err)
	}

	clerkPriv, clerkPub := deterministicKey("independent-clerk-ext")
	otherPriv, otherPub := deterministicKey("independent-clerk-other")
	_ = otherPriv

	signed, err := arbiter.SignDecisionBundle(bundle, "clerk-ext-1", clerkPriv)
	if err != nil {
		t.Fatalf("SignDecisionBundle: %v", err)
	}
	if err := arbiter.VerifyBundle(signed); err != nil {
		t.Fatalf("VerifyBundle(signed): %v", err)
	}

	t.Run("rename_only_clerk_id_rejected", func(t *testing.T) {
		renamed := signed
		cs := *signed.ClerkSignature
		cs.ClerkID = "clerk-renamed-independent"
		renamed.ClerkSignature = &cs
		if err := arbiter.VerifyBundle(renamed); !errors.Is(err, arbiter.ErrInvalidSignature) {
			t.Fatalf("renamed ClerkID error = %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("pinned_clerk_exact_match_passes", func(t *testing.T) {
		opts := arbiter.VerifyOptions{
			PinnedClerks: []arbiter.Reviewer{{ID: "clerk-ext-1", PublicKey: clerkPub}},
		}
		if err := arbiter.VerifyBundleWithOptions(signed, opts); err != nil {
			t.Fatalf("VerifyBundleWithOptions matching pin failed: %v", err)
		}
	})

	t.Run("pinned_clerk_wrong_id_fails", func(t *testing.T) {
		opts := arbiter.VerifyOptions{
			PinnedClerks: []arbiter.Reviewer{{ID: "clerk-expected", PublicKey: clerkPub}},
		}
		if err := arbiter.VerifyBundleWithOptions(signed, opts); !errors.Is(err, arbiter.ErrBundleVerification) {
			t.Fatalf("wrong pinned clerk ID error = %v, want ErrBundleVerification", err)
		}
	})

	t.Run("pinned_clerk_wrong_key_fails", func(t *testing.T) {
		opts := arbiter.VerifyOptions{
			PinnedClerks: []arbiter.Reviewer{{ID: "clerk-ext-1", PublicKey: otherPub}},
		}
		if err := arbiter.VerifyBundleWithOptions(signed, opts); !errors.Is(err, arbiter.ErrBundleVerification) {
			t.Fatalf("wrong pinned clerk key error = %v, want ErrBundleVerification", err)
		}
	})

	t.Run("unsigned_bundle_rejected_when_clerk_required_or_pinned", func(t *testing.T) {
		if err := arbiter.VerifyBundleWithOptions(bundle, arbiter.VerifyOptions{RequireClerkSignature: true}); !errors.Is(err, arbiter.ErrBundleVerification) {
			t.Fatalf("RequireClerkSignature error = %v, want ErrBundleVerification", err)
		}
		opts := arbiter.VerifyOptions{
			PinnedClerks: []arbiter.Reviewer{{ID: "clerk-ext-1", PublicKey: clerkPub}},
		}
		if err := arbiter.VerifyBundleWithOptions(bundle, opts); !errors.Is(err, arbiter.ErrBundleVerification) {
			t.Fatalf("PinnedClerks unsigned error = %v, want ErrBundleVerification", err)
		}
	})
}

func TestRejectOrphanAccordHead(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("fixtures", "disputed-handoff.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var input arbiter.AppealInput
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}

	t.Run("orphan_accord_head_without_bundle_rejected", func(t *testing.T) {
		orphan := input
		orphan.AccordBundle = nil
		if orphan.AccordHead == "" {
			t.Fatalf("expected fixture to include accord_head")
		}
		if _, err := arbiter.Adjudicate(orphan); !errors.Is(err, arbiter.ErrAccordMismatch) {
			t.Fatalf("Adjudicate(orphan accord_head) = %v, want ErrAccordMismatch", err)
		}
	})

	t.Run("proof_free_mode_preserved_when_both_absent", func(t *testing.T) {
		proofFree := input
		proofFree.AccordBundle = nil
		proofFree.AccordHead = ""
		bundle, err := arbiter.Adjudicate(proofFree)
		if err != nil {
			t.Fatalf("Adjudicate(proof-free): %v", err)
		}
		if bundle.Outcome != arbiter.OutcomeDecided || bundle.Accord == nil || bundle.Accord.BundleVerified || bundle.Accord.DispositionAuthorized {
			t.Fatalf("unexpected proof-free bundle: outcome=%s accord=%+v", bundle.Outcome, bundle.Accord)
		}
		if err := arbiter.VerifyBundle(bundle); err != nil {
			t.Fatalf("VerifyBundle(proof-free): %v", err)
		}

		// Tampering an orphan AccordHead into a proof-free DecisionBundle must also fail VerifyBundle.
		tampered := bundle
		accCopy := *bundle.Accord
		accCopy.AccordHead = input.AccordHead
		tampered.Accord = &accCopy
		if err := arbiter.VerifyBundle(tampered); !errors.Is(err, arbiter.ErrAccordMismatch) {
			t.Fatalf("VerifyBundle(orphan accord_head) = %v, want ErrAccordMismatch", err)
		}
	})
}

func TestIndependentNexumIdentitiesAccord(t *testing.T) {
	f := newTestFixture(t, 3, 3, 2, arbiter.TieBreakDeadlock)

	panelIDs := make(map[string]nex.Identity, len(f.Case.Panel))
	for i := range f.Case.Panel {
		id, err := nex.NewIdentity()
		if err != nil {
			t.Fatalf("nex.NewIdentity: %v", err)
		}
		pub, err := id.Public()
		if err != nil {
			t.Fatalf("id.Public: %v", err)
		}
		f.Case.Panel[i].PublicKey = hex.EncodeToString(pub.Signing)
		f.Case.Panel[i].EncryptionKey = hex.EncodeToString(pub.Encryption)
		f.PanelKeys[f.Case.Panel[i].ID] = ed25519.PrivateKey(id.Signing)
		panelIDs[f.Case.Panel[i].ID] = id
	}

	resID, err := nex.NewIdentity()
	if err != nil {
		t.Fatalf("nex.NewIdentity(resolver): %v", err)
	}
	resPub, err := resID.Public()
	if err != nil {
		t.Fatalf("resID.Public: %v", err)
	}
	f.Case.Resolver.PublicKey = hex.EncodeToString(resPub.Signing)
	f.Case.Resolver.EncryptionKey = hex.EncodeToString(resPub.Encryption)
	f.ResolverPriv = ed25519.PrivateKey(resID.Signing)

	f.CaseDigest, err = arbiter.CaseDigest(f.Case)
	if err != nil {
		t.Fatalf("CaseDigest: %v", err)
	}

	votes := []arbiter.SignedVote{
		signVoteHelper(t, f, "panel-a", arbiter.VerdictRemand, "Remand with independent key.", []string{"ev-repro"}, 10*time.Minute),
		signVoteHelper(t, f, "panel-b", arbiter.VerdictRemand, "Remand confirmed.", []string{"ev-repro"}, 20*time.Minute),
		signVoteHelper(t, f, "panel-c", arbiter.VerdictUphold, "Dissent with independent key.", []string{"ev-handoff"}, 30*time.Minute),
	}

	// BuildSignedAccordBundle must refuse placeholder substitution when EncryptionKey is pinned.
	if _, _, _, err := arbiter.BuildSignedAccordBundle(f.Case, votes, f.EvaluatedAt, f.PanelKeys, f.ResolverPriv); !errors.Is(err, arbiter.ErrAccordMismatch) {
		t.Fatalf("BuildSignedAccordBundle with pinned EncryptionKey = %v, want ErrAccordMismatch", err)
	}

	accBundle, accHead, _, err := arbiter.BuildSignedAccordBundleWithIdentities(f.Case, votes, f.EvaluatedAt, panelIDs, resID)
	if err != nil {
		t.Fatalf("BuildSignedAccordBundleWithIdentities: %v", err)
	}
	bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:         f.Case,
		Votes:        votes,
		EvaluatedAt:  f.EvaluatedAt,
		AccordBundle: &accBundle,
		AccordHead:   accHead,
	})
	if err != nil {
		t.Fatalf("Adjudicate: %v", err)
	}
	if bundle.Accord == nil || !bundle.Accord.BundleVerified || !bundle.Accord.DispositionAuthorized {
		t.Fatalf("expected verified accord with independent nex.Identity keys, got %+v", bundle.Accord)
	}
	if err := arbiter.VerifyBundle(bundle); err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
}

func TestFixturesEndToEnd(t *testing.T) {
	fixtures := []struct {
		file        string
		wantOutcome arbiter.OutcomeStatus
		wantVerdict arbiter.Verdict
		wantDiss    int
		wantAuth    bool
	}{
		{
			file:        "disputed-handoff.json",
			wantOutcome: arbiter.OutcomeDecided,
			wantVerdict: arbiter.VerdictRemand,
			wantDiss:    1,
			wantAuth:    true,
		},
		{
			file:        "deadlocked-tie.json",
			wantOutcome: arbiter.OutcomeDeadlocked,
			wantVerdict: "",
			wantDiss:    0,
			wantAuth:    false,
		},
		{
			file:        "expired-appeal.json",
			wantOutcome: arbiter.OutcomeExpired,
			wantVerdict: "",
			wantDiss:    0,
			wantAuth:    false,
		},
	}

	for _, tc := range fixtures {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("fixtures", tc.file))
			if err != nil {
				t.Fatalf("read fixture: %v", err)
			}
			var input arbiter.AppealInput
			if err := json.Unmarshal(raw, &input); err != nil {
				t.Fatalf("unmarshal fixture: %v", err)
			}
			bundle, err := arbiter.Adjudicate(input)
			if err != nil {
				t.Fatalf("Adjudicate(%s): %v", tc.file, err)
			}
			if bundle.Outcome != tc.wantOutcome || bundle.WinningVerdict != tc.wantVerdict || len(bundle.Dissents) != tc.wantDiss {
				t.Fatalf("%s: got (%s, %s, dissents=%d), want (%s, %s, dissents=%d)",
					tc.file, bundle.Outcome, bundle.WinningVerdict, len(bundle.Dissents),
					tc.wantOutcome, tc.wantVerdict, tc.wantDiss)
			}
			if bundle.Accord == nil || !bundle.Accord.BundleVerified || bundle.Accord.DispositionAuthorized != tc.wantAuth {
				t.Fatalf("%s: unexpected accord state: %+v", tc.file, bundle.Accord)
			}
			if err := arbiter.VerifyBundle(bundle); err != nil {
				t.Fatalf("VerifyBundle(%s): %v", tc.file, err)
			}
		})
	}
}
