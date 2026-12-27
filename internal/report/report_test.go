package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zhaizhoux/fluxvet/internal/analyzer"
)

func TestReportFormats(t *testing.T) {
	res := analyzer.Result{
		FilesScanned: 1,
		Scores: []analyzer.FileScore{
			{File: "flux.yaml", Score: 65, Grade: "WEAK", Findings: 1},
		},
		Findings: []analyzer.Finding{
			{
				RuleID:   "FX002",
				RuleName: "missing-service-account-impersonation",
				Severity: analyzer.SeverityCritical,
				Category: "rbac",
				CWE:      "CWE-250",
				File:     "flux.yaml",
				Line:     20,
				Resource: "Kustomization/app",
				Message:  "Kustomization omits serviceAccountName",
				Fix:      "Set spec.serviceAccountName.",
			},
		},
	}

	var tb bytes.Buffer
	if err := WriteTable(&tb, res); err != nil {
		t.Fatalf("WriteTable error: %v", err)
	}
	if !strings.Contains(tb.String(), "hardening score 65/100") || !strings.Contains(tb.String(), "FX002") {
		t.Fatalf("unexpected table output:\n%s", tb.String())
	}

	var jb bytes.Buffer
	if err := WriteJSON(&jb, res); err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}
	var parsed JSONReport
	if err := json.Unmarshal(jb.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed.Summary.Critical != 1 {
		t.Fatalf("unexpected JSON summary: %+v", parsed.Summary)
	}

	var sb bytes.Buffer
	if err := WriteSARIF(&sb, res, "0.1.0"); err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}
	if !strings.Contains(sb.String(), `"version": "2.1.0"`) || !strings.Contains(sb.String(), `"ruleId": "FX002"`) {
		t.Fatalf("unexpected SARIF output:\n%s", sb.String())
	}

	var empty bytes.Buffer
	if err := WriteTable(&empty, analyzer.Result{FilesScanned: 0}); err != nil {
		t.Fatalf("WriteTable empty error: %v", err)
	}
	if !strings.Contains(empty.String(), "No Flux CD") {
		t.Fatalf("unexpected empty output: %s", empty.String())
	}
}
