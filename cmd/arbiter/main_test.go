package main

import (
	"bytes"
	"encoding/json"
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
