package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WillBeebe/arbiter"
)

func TestCLIDemoOutputSchema(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"demo"}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("demo exit = %d, stderr = %s", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr from demo: %s", stderr.String())
	}

	var rep arbiter.AgentReport
	if err := decodeStrictJSON(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("demo stdout is not exactly one valid JSON object: %v\nstdout:\n%s", err, stdout.String())
	}
	if rep.Schema != "agent-report/v1" {
		t.Fatalf("schema = %q, want agent-report/v1", rep.Schema)
	}
	if rep.Project != "arbiter" {
		t.Fatalf("project = %q, want arbiter", rep.Project)
	}
	if rep.Status != "ok" {
		t.Fatalf("status = %q, want ok", rep.Status)
	}
	if strings.TrimSpace(rep.Summary) == "" {
		t.Fatalf("summary must be non-empty")
	}
	resMap, ok := rep.Result.(map[string]any)
	if !ok {
		t.Fatalf("result is not a JSON object: %T", rep.Result)
	}
	if resMap["bundle_verified"] != true || resMap["winning_verdict"] != "remand_for_rework" || resMap["effects_policy"] != "none" {
		t.Fatalf("unexpected demo result: %+v", resMap)
	}
}

func TestCLIAdjudicateAndVerifyFixtures(t *testing.T) {
	cases := []struct {
		fixture    string
		wantStatus string
	}{
		{"disputed-handoff.json", "ok"},
		{"deadlocked-tie.json", "attention"},
		{"expired-appeal.json", "attention"},
	}

	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			path := filepath.Join("..", "..", "fixtures", tc.fixture)

			// 1. Adjudicate to DecisionBundle JSON
			var adjOut, adjErr bytes.Buffer
			if code := run([]string{"adjudicate", path}, strings.NewReader(""), &adjOut, &adjErr); code != exitOK {
				t.Fatalf("adjudicate %s exit=%d stderr=%s", tc.fixture, code, adjErr.String())
			}

			// 2. Pipe DecisionBundle into verify via stdin
			var verOut, verErr bytes.Buffer
			if code := run([]string{"verify", "-"}, bytes.NewReader(adjOut.Bytes()), &verOut, &verErr); code != exitOK {
				t.Fatalf("verify %s exit=%d stderr=%s", tc.fixture, code, verErr.String())
			}
			var verRes map[string]any
			if err := json.Unmarshal(verOut.Bytes(), &verRes); err != nil {
				t.Fatalf("parse verify output: %v", err)
			}
			if verRes["verified"] != true || verRes["accord_verified"] != true {
				t.Fatalf("unexpected verify result: %+v", verRes)
			}

			// 3. Adjudicate with -report flag for Legatus envelope
			var repOut, repErr bytes.Buffer
			if code := run([]string{"adjudicate", "-report", path}, strings.NewReader(""), &repOut, &repErr); code != exitOK {
				t.Fatalf("adjudicate -report %s exit=%d stderr=%s", tc.fixture, code, repErr.String())
			}
			var rep arbiter.AgentReport
			if err := json.Unmarshal(repOut.Bytes(), &rep); err != nil {
				t.Fatalf("parse report: %v", err)
			}
			if rep.Schema != "agent-report/v1" || rep.Project != "arbiter" || rep.Status != tc.wantStatus {
				t.Fatalf("got (%s, %s, %s), want (agent-report/v1, arbiter, %s)", rep.Schema, rep.Project, rep.Status, tc.wantStatus)
			}
		})
	}
}

func TestCLIAdjudicateOutFileAndTamperVerifyFailure(t *testing.T) {
	tmp := t.TempDir()
	outPath := filepath.Join(tmp, "bundle.json")
	fixturePath := filepath.Join("..", "..", "fixtures", "disputed-handoff.json")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"adjudicate", "-out", outPath, fixturePath}, strings.NewReader(""), &stdout, &stderr); code != exitOK {
		t.Fatalf("adjudicate -out failed: code=%d stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify", outPath}, strings.NewReader(""), &stdout, &stderr); code != exitOK {
		t.Fatalf("verify file failed: code=%d stderr=%s", code, stderr.String())
	}

	// Tamper the decision bundle JSON and confirm verify exits 1.
	var adjOut bytes.Buffer
	stderr.Reset()
	if code := run([]string{"adjudicate", fixturePath}, strings.NewReader(""), &adjOut, &stderr); code != exitOK {
		t.Fatalf("adjudicate failed: %s", stderr.String())
	}
	tampered := bytes.Replace(adjOut.Bytes(), []byte(`"remand_for_rework"`), []byte(`"uphold_handoff"`), 1)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify", "-report", "-"}, bytes.NewReader(tampered), &stdout, &stderr); code != exitFail {
		t.Fatalf("tampered verify exit = %d, want %d", code, exitFail)
	}
	var rep arbiter.AgentReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("expected error agent-report/v1 json: %v", err)
	}
	if rep.Status != "error" {
		t.Fatalf("status = %q, want error", rep.Status)
	}
}

func TestCLIFailureExits(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		stdin    string
		wantExit int
	}{
		{"no_args", nil, "", exitUsage},
		{"unknown_command", []string{"bogus"}, "", exitUsage},
		{"demo_extra_arg", []string{"demo", "extra"}, "", exitUsage},
		{"adjudicate_missing_arg", []string{"adjudicate"}, "", exitUsage},
		{"verify_missing_arg", []string{"verify"}, "", exitUsage},
		{"adjudicate_missing_file", []string{"adjudicate", "/nonexistent/case.json"}, "", exitFail},
		{"adjudicate_malformed_json", []string{"adjudicate", "-"}, "{not json", exitFail},
		{"adjudicate_unknown_field", []string{"adjudicate", "-"}, `{"unknown":true}`, exitFail},
		{"verify_malformed_json", []string{"verify", "-"}, "[]", exitFail},
		{"verify_partial_clerk_pin_id_only", []string{"verify", "-clerk-id", "clerk-1", "-"}, "{}", exitUsage},
		{"verify_partial_clerk_pin_pub_only", []string{"verify", "-clerk-pub", "abcd", "-"}, "{}", exitUsage},
		{"adjudicate_duplicate_json_key", []string{"adjudicate", "-"}, `{"case":{"quorum":3,"Quorum":1}}`, exitFail},
		{"adjudicate_invalid_utf8", []string{"adjudicate", "-"}, "{\"case\": \"\xff\"}", exitFail},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, strings.NewReader(tc.stdin), &stdout, &stderr)
			if code != tc.wantExit {
				t.Fatalf("args=%v exit=%d, want %d (stderr=%q)", tc.args, code, tc.wantExit, stderr.String())
			}
		})
	}
}

func TestCLIOrphanAccordHeadAndProofFreeMode(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "fixtures", "disputed-handoff.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}

	// Remove ONLY accord_bundle, leaving accord_head -> must fail closed.
	delete(doc, "accord_bundle")
	orphanRaw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal orphan: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"adjudicate", "-"}, bytes.NewReader(orphanRaw), &stdout, &stderr); code != exitFail {
		t.Fatalf("orphan accord_head exit = %d, want %d (stdout=%s stderr=%s)", code, exitFail, stdout.String(), stderr.String())
	}

	// Remove accord_head as well -> proof-free mode must succeed and verify cleanly.
	delete(doc, "accord_head")
	proofFreeRaw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal proof-free: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"adjudicate", "-"}, bytes.NewReader(proofFreeRaw), &stdout, &stderr); code != exitOK {
		t.Fatalf("proof-free adjudicate exit = %d, stderr=%s", code, stderr.String())
	}
	var verOut, verErr bytes.Buffer
	if code := run([]string{"verify", "-"}, bytes.NewReader(stdout.Bytes()), &verOut, &verErr); code != exitOK {
		t.Fatalf("proof-free verify exit = %d, stderr=%s", code, verErr.String())
	}
}

func TestCLISymlinkAndOutputAliasRefusal(t *testing.T) {
	tmp := t.TempDir()
	fixturePath := filepath.Join("..", "..", "fixtures", "disputed-handoff.json")
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	localCase := filepath.Join(tmp, "case.json")
	if err := os.WriteFile(localCase, raw, 0o600); err != nil {
		t.Fatalf("write local case: %v", err)
	}

	// Symlink input must be rejected.
	symIn := filepath.Join(tmp, "case-link.json")
	if err := os.Symlink(localCase, symIn); err != nil {
		t.Fatalf("symlink input: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"adjudicate", symIn}, strings.NewReader(""), &stdout, &stderr); code != exitFail {
		t.Fatalf("symlink input exit = %d, want %d", code, exitFail)
	}

	// Symlink -out target must be rejected.
	target := filepath.Join(tmp, "real-target.json")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	symOut := filepath.Join(tmp, "out-link.json")
	if err := os.Symlink(target, symOut); err != nil {
		t.Fatalf("symlink out: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"adjudicate", "-out", symOut, localCase}, strings.NewReader(""), &stdout, &stderr); code != exitFail {
		t.Fatalf("symlink -out exit = %d, want %d", code, exitFail)
	}
	kept, _ := os.ReadFile(target)
	if string(kept) != "keep" {
		t.Fatalf("symlink target was modified: %q", string(kept))
	}

	// -out aliasing input file must be rejected and preserve original input.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"adjudicate", "-out", localCase, localCase}, strings.NewReader(""), &stdout, &stderr); code != exitFail {
		t.Fatalf("aliased -out exit = %d, want %d", code, exitFail)
	}
	after, _ := os.ReadFile(localCase)
	if !bytes.Equal(after, raw) {
		t.Fatalf("aliased input file was modified")
	}
}

func TestCLIVerifyClerkPinFlags(t *testing.T) {
	bundle, err := buildDemoBundle()
	if err != nil {
		t.Fatalf("buildDemoBundle: %v", err)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal demo bundle: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{
		"verify",
		"-require-clerk-sig",
		"-clerk-id", bundle.ClerkSignature.ClerkID,
		"-clerk-pub", bundle.ClerkSignature.PublicKey,
		"-",
	}, bytes.NewReader(raw), &stdout, &stderr); code != exitOK {
		t.Fatalf("matching clerk pin verify failed: code=%d stderr=%s", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"verify",
		"-clerk-id", "wrong-clerk",
		"-clerk-pub", bundle.ClerkSignature.PublicKey,
		"-",
	}, bytes.NewReader(raw), &stdout, &stderr); code != exitFail {
		t.Fatalf("mismatched clerk pin exit = %d, want %d", code, exitFail)
	}
}
