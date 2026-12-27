package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

const hardenedFlux = `
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata:
  name: platform-repo
spec:
  interval: 5m
  url: https://github.com/org/platform-gitops.git
  ref:
    semver: ">=1.0.0 <2.0.0"
  verify:
    mode: head
    secretRef:
      name: gpg-public-keys
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata:
  name: bitnami
spec:
  interval: 10m
  url: https://charts.example.com/stable
  passCredentials: false
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: payments
spec:
  interval: 5m
  timeout: 3m
  serviceAccountName: payments-reconciler
  prune: true
  force: false
  wait: true
  path: ./deploy/prod
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: payments-chart
spec:
  interval: 10m
  timeout: 5m
  serviceAccountName: payments-reconciler
  upgrade:
    remediation:
      retries: 3
      remediateLastFailure: true
  valuesFrom:
    - kind: Secret
      name: payments-secrets
`

const insecureFlux = `
apiVersion: source.toolkit.fluxcd.io/v1beta2
kind: GitRepository
metadata:
  name: app-git
spec:
  interval: 10s
  url: http://git.example.com/org/app.git
  ref:
    branch: main
---
apiVersion: source.toolkit.fluxcd.io/v1beta2
kind: HelmRepository
metadata:
  name: charts
spec:
  interval: 5m
  url: https://charts.example.com
  insecure: true
  passCredentials: true
---
apiVersion: kustomize.toolkit.fluxcd.io/v1beta2
kind: Kustomization
metadata:
  name: app-ks
spec:
  interval: 5m
  suspend: true
  prune: false
  force: true
  path: ./deploy
---
apiVersion: helm.toolkit.fluxcd.io/v2beta1
kind: HelmRelease
metadata:
  name: app-hr
spec:
  interval: 5m
  values:
    dbPassword: demo-placeholder-flux-secret
`

func TestHardenedFluxZeroFindings(t *testing.T) {
	res := AnalyzeContent("flux.yaml", hardenedFlux, Options{})
	if len(res.Findings) != 0 {
		for _, f := range res.Findings {
			t.Errorf("unexpected finding %s (%s:%d): %s", f.RuleID, f.File, f.Line, f.Message)
		}
	}
	if len(res.Scores) != 1 || res.Scores[0].Score != 100 || res.Scores[0].Grade != "HARDENED" {
		t.Fatalf("expected 100/HARDENED, got %+v", res.Scores)
	}
}

func TestInsecureFluxTriggersAll14Rules(t *testing.T) {
	res := AnalyzeContent("flux.yaml", insecureFlux, Options{})
	hit := make(map[string]bool)
	for _, f := range res.Findings {
		hit[f.RuleID] = true
	}
	for _, r := range Rules {
		if !hit[r.ID] {
			t.Errorf("expected rule %s (%s) to trigger", r.ID, r.Name)
		}
	}
	if res.Scores[0].Grade != "CRITICAL" {
		t.Errorf("expected CRITICAL grade, got %+v", res.Scores[0])
	}
}

func TestInlineSuppressionAndDirWalk(t *testing.T) {
	dir := t.TempDir()
	cfg := `# fluxvet:ignore-file FX002,FX010,FX011
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: demo
spec:
  interval: 5m
  prune: true
`
	p := filepath.Join(dir, "ks.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths error: %v", err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 file & 0 findings, got %d files, %+v", res.FilesScanned, res.Findings)
	}
}
