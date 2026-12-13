package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/arbiter"
)

const (
	exitOK        = 0
	exitFail      = 1
	exitUsage     = 2
	maxInputBytes = 4 << 20
	maxJSONDepth  = 64
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "adjudicate":
		return runAdjudicate(args[1:], stdin, stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdin, stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "arbiter: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return exitUsage
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: arbiter <command> [flags] [args]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  demo                             Run offline self-contained appeal demo (agent-report/v1 JSON)")
	fmt.Fprintln(w, "  adjudicate [flags] <case.json|-> Adjudicate a disputed handoff case JSON into a DecisionBundle")
	fmt.Fprintln(w, "  verify [flags] <bundle.json|->   Independently verify a DecisionBundle JSON offline")
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "arbiter demo: unexpected arguments (run with no flags)")
		return exitUsage
	}

	bundle, err := buildDemoBundle()
	if err != nil {
		rep := arbiter.AgentReport{
			Schema:  arbiter.AgentReportSchema,
			Project: "arbiter",
			Status:  "error",
			Summary: fmt.Sprintf("Demo adjudication failed: %v", err),
			Result:  map[string]any{"error": err.Error()},
		}
		_ = writeJSON(stdout, rep, false)
		return exitFail
	}

	if err := arbiter.VerifyBundle(bundle); err != nil {
		rep := arbiter.AgentReport{
			Schema:  arbiter.AgentReportSchema,
			Project: "arbiter",
			Status:  "error",
			Summary: fmt.Sprintf("Demo decision bundle verification failed: %v", err),
			Result:  map[string]any{"error": err.Error()},
		}
		_ = writeJSON(stdout, rep, false)
		return exitFail
	}

	excludedCount := 1 + len(bundle.Case.Excluded.OriginalReviewers) + len(bundle.Case.Excluded.InterestedParties)
	accordSummary := map[string]any{}
	if bundle.Accord != nil {
		accordSummary = map[string]any{
			"accord_id":              bundle.Accord.AccordID,
			"accord_head":            bundle.Accord.AccordHead,
			"phase":                  bundle.Accord.Phase,
			"winning_option_id":      bundle.Accord.WinningOptionID,
			"winning_commitment":     bundle.Accord.WinningCommitment,
			"outcome_hash":           bundle.Accord.OutcomeHash,
			"bundle_verified":        bundle.Accord.BundleVerified,
			"disposition_authorized": bundle.Accord.DispositionAuthorized,
		}
	}

	report := arbiter.AgentReport{
		Schema:  arbiter.AgentReportSchema,
		Project: "arbiter",
		Status:  "ok",
		Summary: fmt.Sprintf(
			"Adjudicated disputed handoff appeal %s with %d fresh independent reviewers (2-1 %s, %d dissent preserved) and verified Nexum v3.3.0 Accord bundle.",
			bundle.Case.CaseID,
			len(bundle.Case.Panel),
			bundle.WinningVerdict,
			len(bundle.Dissents),
		),
		Result: map[string]any{
			"case_id":              bundle.Case.CaseID,
			"handoff_id":           bundle.Case.HandoffID,
			"case_digest":          bundle.CaseDigest,
			"contested_artifact":   bundle.Case.Artifact,
			"evidence_count":       len(bundle.Case.Evidence),
			"panel_size":           len(bundle.Case.Panel),
			"excluded_party_count": excludedCount,
			"panel_independent":    true,
			"outcome":              bundle.Outcome,
			"winning_verdict":      bundle.WinningVerdict,
			"nexum_disposition":    bundle.NexumDisposition,
			"quorum_required":      bundle.QuorumRequired,
			"participating_count":  bundle.ParticipatingCount,
			"tallies":              bundle.Tallies,
			"dissent_count":        len(bundle.Dissents),
			"dissents":             bundle.Dissents,
			"effects_policy":       bundle.EffectsPolicy,
			"nexum_accord":         accordSummary,
			"bundle_digest":        bundle.BundleDigest,
			"bundle_verified":      true,
			"clerk_signed":         bundle.ClerkSignature != nil,
		},
	}

	if err := writeJSON(stdout, report, false); err != nil {
		fmt.Fprintf(stderr, "arbiter demo: write json: %v\n", err)
		return exitFail
	}
	return exitOK
}

func runAdjudicate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adjudicate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("out", "", "Write decision bundle JSON to file instead of stdout")
	asReport := fs.Bool("report", false, "Wrap output in agent-report/v1 envelope")
	compact := fs.Bool("compact", false, "Emit compact single-line JSON")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "arbiter adjudicate: expected exactly one argument (<case.json|->)")
		return exitUsage
	}

	raw, err := readInput(fs.Arg(0), stdin)
	if err != nil {
		return failAdjudicate(stdout, stderr, *asReport, *compact, fmt.Errorf("read input: %w", err))
	}

	var input arbiter.AppealInput
	if err := decodeStrictJSON(raw, &input); err != nil {
		return failAdjudicate(stdout, stderr, *asReport, *compact, fmt.Errorf("parse appeal input json: %w", err))
	}

	bundle, err := arbiter.Adjudicate(input)
	if err != nil {
		return failAdjudicate(stdout, stderr, *asReport, *compact, err)
	}
	if err := arbiter.VerifyBundle(bundle); err != nil {
		return failAdjudicate(stdout, stderr, *asReport, *compact, err)
	}

	var payload any = bundle
	if *asReport {
		status := "ok"
		summary := fmt.Sprintf("Adjudicated appeal %s: %s (%s).", bundle.Case.CaseID, bundle.Outcome, bundle.WinningVerdict)
		if bundle.Outcome != arbiter.OutcomeDecided {
			status = "attention"
			reason := string(bundle.DeadlockReason)
			if bundle.Outcome == arbiter.OutcomeExpired {
				reason = bundle.ExpiryReason
			}
			summary = fmt.Sprintf("Appeal %s resolved without winner: %s (%s).", bundle.Case.CaseID, bundle.Outcome, reason)
		}
		payload = arbiter.AgentReport{
			Schema:  arbiter.AgentReportSchema,
			Project: "arbiter",
			Status:  status,
			Summary: summary,
			Result:  bundle,
		}
	}

	if *outPath != "" {
		if err := validateOutputPath(*outPath, fs.Arg(0)); err != nil {
			return failAdjudicate(stdout, stderr, *asReport, *compact, err)
		}
		var buf bytes.Buffer
		if err := writeJSON(&buf, payload, *compact); err != nil {
			fmt.Fprintf(stderr, "arbiter adjudicate: encode json: %v\n", err)
			return exitFail
		}
		if err := writeFileSafe(*outPath, buf.Bytes()); err != nil {
			fmt.Fprintf(stderr, "arbiter adjudicate: write %s: %v\n", *outPath, err)
			return exitFail
		}
		return exitOK
	}

	if err := writeJSON(stdout, payload, *compact); err != nil {
		fmt.Fprintf(stderr, "arbiter adjudicate: write stdout: %v\n", err)
		return exitFail
	}
	return exitOK
}

func failAdjudicate(stdout, stderr io.Writer, asReport, compact bool, err error) int {
	if asReport {
		rep := arbiter.AgentReport{
			Schema:  arbiter.AgentReportSchema,
			Project: "arbiter",
			Status:  "error",
			Summary: fmt.Sprintf("Adjudication rejected: %v", err),
			Result:  map[string]any{"error": err.Error()},
		}
		_ = writeJSON(stdout, rep, compact)
	} else {
		fmt.Fprintf(stderr, "arbiter adjudicate: %v\n", err)
	}
	return exitFail
}

func runVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asReport := fs.Bool("report", false, "Emit verification result as agent-report/v1 JSON")
	compact := fs.Bool("compact", false, "Emit compact single-line JSON")
	requireClerkSig := fs.Bool("require-clerk-sig", false, "Require a valid independent clerk signature on the bundle")
	clerkID := fs.String("clerk-id", "", "Pin expected independent clerk ID (requires -clerk-pub)")
	clerkPub := fs.String("clerk-pub", "", "Pin expected independent clerk Ed25519 public key hex (requires -clerk-id)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "arbiter verify: expected exactly one argument (<bundle.json|->)")
		return exitUsage
	}

	var opts arbiter.VerifyOptions
	opts.RequireClerkSignature = *requireClerkSig
	if *clerkID != "" || *clerkPub != "" {
		if strings.TrimSpace(*clerkID) == "" || strings.TrimSpace(*clerkPub) == "" {
			fmt.Fprintln(stderr, "arbiter verify: -clerk-id and -clerk-pub must both be non-empty when pinning a clerk")
			return exitUsage
		}
		opts.PinnedClerks = []arbiter.Reviewer{{ID: *clerkID, PublicKey: *clerkPub}}
	}

	raw, err := readInput(fs.Arg(0), stdin)
	if err != nil {
		return failVerify(stdout, stderr, *asReport, *compact, fmt.Errorf("read input: %w", err))
	}

	var bundle arbiter.DecisionBundle
	if err := decodeStrictJSON(raw, &bundle); err != nil {
		return failVerify(stdout, stderr, *asReport, *compact, fmt.Errorf("parse decision bundle json: %w", err))
	}

	if err := arbiter.VerifyBundleWithOptions(bundle, opts); err != nil {
		return failVerify(stdout, stderr, *asReport, *compact, err)
	}

	accordVerified := false
	dispositionAuthorized := false
	accordID := ""
	if bundle.Accord != nil {
		accordVerified = bundle.Accord.BundleVerified
		dispositionAuthorized = bundle.Accord.DispositionAuthorized
		accordID = bundle.Accord.AccordID
	}

	res := map[string]any{
		"verified":               true,
		"case_id":                bundle.Case.CaseID,
		"case_digest":            bundle.CaseDigest,
		"bundle_digest":          bundle.BundleDigest,
		"outcome":                bundle.Outcome,
		"winning_verdict":        bundle.WinningVerdict,
		"nexum_disposition":      bundle.NexumDisposition,
		"participating_count":    bundle.ParticipatingCount,
		"dissent_count":          len(bundle.Dissents),
		"accord_id":              accordID,
		"accord_verified":        accordVerified,
		"disposition_authorized": dispositionAuthorized,
		"clerk_signed":           bundle.ClerkSignature != nil,
		"effects_policy":         bundle.EffectsPolicy,
	}

	var payload any = res
	if *asReport {
		status := "ok"
		if bundle.Outcome != arbiter.OutcomeDecided {
			status = "attention"
		}
		payload = arbiter.AgentReport{
			Schema:  arbiter.AgentReportSchema,
			Project: "arbiter",
			Status:  status,
			Summary: fmt.Sprintf("Verified decision bundle for appeal %s (%s).", bundle.Case.CaseID, bundle.Outcome),
			Result:  res,
		}
	}

	if err := writeJSON(stdout, payload, *compact); err != nil {
		fmt.Fprintf(stderr, "arbiter verify: write stdout: %v\n", err)
		return exitFail
	}
	return exitOK
}

func failVerify(stdout, stderr io.Writer, asReport, compact bool, err error) int {
	if asReport {
		rep := arbiter.AgentReport{
			Schema:  arbiter.AgentReportSchema,
			Project: "arbiter",
			Status:  "error",
			Summary: fmt.Sprintf("Decision bundle verification failed: %v", err),
			Result:  map[string]any{"verified": false, "error": err.Error()},
		}
		_ = writeJSON(stdout, rep, compact)
	} else {
		fmt.Fprintf(stderr, "arbiter verify: %v\n", err)
	}
	return exitFail
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		raw, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
		if err != nil {
			return nil, err
		}
		if len(raw) > maxInputBytes {
			return nil, fmt.Errorf("input exceeds maximum size of %d bytes", maxInputBytes)
		}
		return raw, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read symlink %q", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular file %q", path)
	}
	if info.Size() > maxInputBytes {
		return nil, fmt.Errorf("input file %q exceeds maximum size of %d bytes", path, maxInputBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxInputBytes {
		return nil, fmt.Errorf("input file %q exceeds maximum size of %d bytes", path, maxInputBytes)
	}
	return raw, nil
}

func validateOutputPath(outPath, inputArg string) error {
	cleanOut := filepath.Clean(outPath)
	absOut, err := filepath.Abs(cleanOut)
	if err != nil {
		return fmt.Errorf("resolve output path: %w", err)
	}
	if inputArg != "-" {
		absIn, err := filepath.Abs(filepath.Clean(inputArg))
		if err == nil && absOut == absIn {
			return fmt.Errorf("output path %q aliases input file", outPath)
		}
	}
	if info, err := os.Lstat(cleanOut); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write through symlink %q", outPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", outPath)
		}
		if inputArg != "-" {
			if inInfo, inErr := os.Lstat(inputArg); inErr == nil && os.SameFile(info, inInfo) {
				return fmt.Errorf("output path %q aliases input file", outPath)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileSafe(outPath string, data []byte) error {
	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".arbiter-out-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func validateStrictJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("input contains invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := validateJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("JSON nesting exceeds maximum depth of %d", maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("expected string object key")
			}
			norm := strings.ToLower(key)
			if _, dup := seen[norm]; dup {
				return fmt.Errorf("duplicate or case-variant JSON key %q", key)
			}
			seen[norm] = struct{}{}
			if err := validateJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("expected closing '}'")
		}
	case '[':
		for dec.More() {
			if err := validateJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("expected closing ']'")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	if err := validateStrictJSON(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func writeJSON(w io.Writer, v any, compact bool) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if !compact {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(v)
}

func demoKey(label string) (ed25519.PrivateKey, string) {
	sum := sha256.Sum256([]byte("arbiter/demo-ephemeral-key/v1:" + label))
	priv := ed25519.NewKeyFromSeed(sum[:])
	pub := priv.Public().(ed25519.PublicKey)
	return priv, hex.EncodeToString(pub)
}

func buildDemoBundle() (arbiter.DecisionBundle, error) {
	_, authorPub := demoKey("author-builder")
	_, origRev1Pub := demoKey("orig-rev-alpha")
	_, origRev2Pub := demoKey("orig-rev-beta")
	_, sponsorPub := demoKey("sponsor-ops")
	_, appellantPub := demoKey("appellant-qa")

	panel1Priv, panel1Pub := demoKey("panel-1")
	panel2Priv, panel2Pub := demoKey("panel-2")
	panel3Priv, panel3Pub := demoKey("panel-3")
	resolverPriv, resolverPub := demoKey("clerk-resolver")

	openedAt := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	voteDeadline := openedAt.Add(2 * time.Hour)
	expiresAt := openedAt.Add(3 * time.Hour)
	evaluatedAt := openedAt.Add(2*time.Hour + 15*time.Minute)

	c := arbiter.AppealCase{
		CaseID:        "appeal-demo-001",
		HandoffID:     "handoff-742",
		TaskID:        "task-release-manifest",
		Scope:         "handoff.appeal",
		Summary:       "Appeal over disputed release manifest handoff missing rollback checksum",
		DisputeClaim:  "Appellant contends delivered release manifest omitted rollback artifact checksum required by handoff contract clause 4.2.",
		HandoffDigest: arbiter.SHA256Hex([]byte("handoff-envelope:handoff-742:v1")),
		Artifact: arbiter.ArtifactRef{
			Name:      "release-manifest.json",
			URI:       "artifact://handoff-742/release-manifest.json",
			MediaType: "application/json",
			SHA256:    arbiter.SHA256Hex([]byte(`{"version":"1.4.0","artifacts":[{"name":"worker","sha256":"abc"}]}`)),
		},
		Evidence: []arbiter.EvidenceItem{
			{
				ID:          "ev-handoff-log",
				Kind:        "handoff_receipt",
				SubmittedBy: "agent-builder",
				Summary:     "Original signed handoff receipt and test summary from initial review.",
				SHA256:      arbiter.SHA256Hex([]byte("evidence:handoff-receipt:742")),
			},
			{
				ID:          "ev-repro-diff",
				Kind:        "reproduction_report",
				SubmittedBy: "appellant-qa",
				Summary:     "Independent verification showing rollback_sha256 field absent from delivered manifest.",
				SHA256:      arbiter.SHA256Hex([]byte("evidence:repro-diff:missing-rollback-sha256")),
			},
			{
				ID:          "ev-spec-clause",
				Kind:        "contract_excerpt",
				SubmittedBy: "appellant-qa",
				Summary:     "Clause 4.2 requiring non-empty rollback_sha256 prior to handoff acceptance.",
				SHA256:      arbiter.SHA256Hex([]byte("evidence:contract-clause-4.2:rollback-required")),
			},
		},
		Excluded: arbiter.ExcludedParties{
			Author: arbiter.PartyRef{
				ID:        "agent-builder",
				Role:      "author",
				PublicKey: authorPub,
			},
			OriginalReviewers: []arbiter.PartyRef{
				{ID: "rev-alpha", Role: "original_reviewer", PublicKey: origRev1Pub},
				{ID: "rev-beta", Role: "original_reviewer", PublicKey: origRev2Pub},
			},
			InterestedParties: []arbiter.PartyRef{
				{ID: "sponsor-ops", Role: "sponsor", PublicKey: sponsorPub},
				{ID: "appellant-qa", Role: "appellant", PublicKey: appellantPub},
			},
		},
		Panel: []arbiter.Reviewer{
			{ID: "panel-1", PublicKey: panel1Pub, Weight: 1, Roles: []string{"security"}},
			{ID: "panel-2", PublicKey: panel2Pub, Weight: 1, Roles: []string{"reliability"}},
			{ID: "panel-3", PublicKey: panel3Pub, Weight: 1, Roles: []string{"release"}},
		},
		Resolver: &arbiter.Reviewer{
			ID:        "clerk-resolver",
			PublicKey: resolverPub,
		},
		Rules: arbiter.Rules{
			Quorum:          3,
			MinWinningVotes: 2,
			TieBreak:        arbiter.TieBreakDeadlock,
		},
		OpenedAt:     openedAt,
		VoteDeadline: voteDeadline,
		ExpiresAt:    expiresAt,
	}

	caseDigest, err := arbiter.CaseDigest(c)
	if err != nil {
		return arbiter.DecisionBundle{}, err
	}

	v1, err := arbiter.SignVote(panel1Priv, arbiter.SignedVote{
		ReviewerID:       "panel-1",
		CaseID:           c.CaseID,
		CaseDigest:       caseDigest,
		Verdict:          arbiter.VerdictRemand,
		Rationale:        "Clause 4.2 explicitly mandates rollback_sha256 and ev-repro-diff confirms omission; remand for targeted remediation without invalidating prior build checks.",
		CitedEvidenceIDs: []string{"ev-repro-diff", "ev-spec-clause"},
		CastAt:           openedAt.Add(25 * time.Minute),
	})
	if err != nil {
		return arbiter.DecisionBundle{}, err
	}

	v2, err := arbiter.SignVote(panel2Priv, arbiter.SignedVote{
		ReviewerID:       "panel-2",
		CaseID:           c.CaseID,
		CaseDigest:       caseDigest,
		Verdict:          arbiter.VerdictRemand,
		Rationale:        "Missing rollback checksum creates an unsafe deployment handoff; remand_for_rework is proportional because core artifact builds cleanly.",
		CitedEvidenceIDs: []string{"ev-repro-diff", "ev-spec-clause"},
		CastAt:           openedAt.Add(42 * time.Minute),
	})
	if err != nil {
		return arbiter.DecisionBundle{}, err
	}

	v3, err := arbiter.SignVote(panel3Priv, arbiter.SignedVote{
		ReviewerID:       "panel-3",
		CaseID:           c.CaseID,
		CaseDigest:       caseDigest,
		Verdict:          arbiter.VerdictUphold,
		Rationale:        "Dissent: original handoff receipt passed initial release gate and rollback checksum could be backfilled in a follow-up patch; I would uphold_handoff.",
		CitedEvidenceIDs: []string{"ev-handoff-log"},
		CastAt:           openedAt.Add(55 * time.Minute),
	})
	if err != nil {
		return arbiter.DecisionBundle{}, err
	}

	votes := []arbiter.SignedVote{v1, v2, v3}
	panelKeys := map[string]ed25519.PrivateKey{
		"panel-1": panel1Priv,
		"panel-2": panel2Priv,
		"panel-3": panel3Priv,
	}

	accordBundle, accordHead, _, err := arbiter.BuildSignedAccordBundle(c, votes, evaluatedAt, panelKeys, resolverPriv)
	if err != nil {
		return arbiter.DecisionBundle{}, err
	}

	bundle, err := arbiter.Adjudicate(arbiter.AppealInput{
		Case:         c,
		Votes:        votes,
		EvaluatedAt:  evaluatedAt,
		AccordBundle: &accordBundle,
		AccordHead:   accordHead,
	})
	if err != nil {
		return arbiter.DecisionBundle{}, err
	}

	return arbiter.SignDecisionBundle(bundle, "clerk-resolver", resolverPriv)
}
