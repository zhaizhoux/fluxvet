package analyzer

// Severity represents the impact level of a fluxvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in Flux CD GitOps security or drift rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in a Flux CD manifest.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Resource string   `json:"resource,omitempty"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// FileScore summarizes the 0-100 hardening score of a Flux CD manifest file.
type FileScore struct {
	File     string `json:"file"`
	Score    int    `json:"score"` // 0-100
	Grade    string `json:"grade"` // HARDENED, MODERATE, WEAK, CRITICAL
	Findings int    `json:"findings"`
}

// Rules is the canonical catalog of all 14 fluxvet rules.
var Rules = []Rule{
	{
		ID:          "FX001",
		Name:        "insecure-registry-tls",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-295",
		Title:       "`OCIRepository` / `HelmRepository` sets `insecure: true` (disables TLS verification)",
		Description: "Setting `insecure: true` allows plaintext HTTP or unverified TLS pulls of Kubernetes manifests and Helm charts.",
		Fix:         "Remove `insecure: true` and mount trusted certificates via `certSecretRef`.",
	},
	{
		ID:          "FX002",
		Name:        "missing-service-account-impersonation",
		Severity:    SeverityCritical,
		Category:    "rbac",
		CWE:         "CWE-250",
		Title:       "`Kustomization` or `HelmRelease` omits `spec.serviceAccountName` (defaults to controller cluster-admin)",
		Description: "Without `serviceAccountName`, Flux reconciles tenant manifests using the controller's cluster-admin ServiceAccount, breaking multi-tenant isolation.",
		Fix:         "Set `spec.serviceAccountName` to a namespace-scoped least-privilege ServiceAccount.",
	},
	{
		ID:          "FX003",
		Name:        "hardcoded-secret-in-values",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded credential, token, or password inside `HelmRelease.spec.values` or `url`",
		Description: "Embedding plaintext secrets inside Flux YAML commits credentials to Git and stores them unencrypted in Kubernetes CRDs.",
		Fix:         "Reference Kubernetes Secrets via `valuesFrom: [{ kind: Secret }]` or SOPS/External Secrets.",
	},
	{
		ID:          "FX004",
		Name:        "plaintext-http-source-url",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "Source `url` uses plaintext `http://`",
		Description: "Fetching Git repositories or Helm indexes over plaintext `http://` allows MITM manifest tampering.",
		Fix:         "Switch source `url` to `https://`, `ssh://`, or `oci://`.",
	},
	{
		ID:          "FX005",
		Name:        "mutable-source-ref",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "Source tracks mutable `branch: main`/`master` or `tag: latest` instead of pinned tag/semver/digest",
		Description: "Unpinned Git branches or `:latest` OCI tags allow unreviewed commits or tag rewrites to roll directly into clusters.",
		Fix:         "Pin `ref.semver` / `ref.tag` / `ref.commit` (or `ref.digest` on `OCIRepository`).",
	},
	{
		ID:          "FX006",
		Name:        "missing-artifact-signature-verification",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-345",
		Title:       "`GitRepository` or `OCIRepository` omits cryptographic `verify:` configuration",
		Description: "Without GPG (`GitRepository.spec.verify`) or Cosign/Notation (`OCIRepository.spec.verify`), compromised repo credentials can push unsigned manifests.",
		Fix:         "Enable `spec.verify` with GPG keys (`GitRepository`) or Cosign/Notation (`OCIRepository`).",
	},
	{
		ID:          "FX007",
		Name:        "helm-pass-credentials-enabled",
		Severity:    SeverityHigh,
		Category:    "secrets",
		CWE:         "CWE-200",
		Title:       "`HelmRepository` enables `passCredentials: true`",
		Description: "Forwarding repository credentials to external chart hosts referenced in `index.yaml` risks leaking private registry tokens.",
		Fix:         "Remove `passCredentials: true` unless every redirect host is explicitly controlled by your organization.",
	},
	{
		ID:          "FX008",
		Name:        "force-recreate-or-prune-disabled",
		Severity:    SeverityHigh,
		Category:    "drift",
		Title:       "`Kustomization` sets `force: true` (downtime) or `prune: false` (orphaned resources)",
		Description: "`force: true` deletes and recreates immutable objects on mismatch; `prune: false` leaves removed manifests running forever.",
		Fix:         "Set `prune: true` and `force: false` on production `Kustomization` resources.",
	},
	{
		ID:          "FX009",
		Name:        "helm-release-missing-remediation",
		Severity:    SeverityHigh,
		Category:    "availability",
		Title:       "`HelmRelease` omits `upgrade.remediation` rollback/retry policy",
		Description: "Without `upgrade.remediation`, failed Helm upgrades leave releases stuck in a broken state instead of rolling back automatically.",
		Fix:         "Configure `spec.upgrade.remediation: { retries: 3, remediateLastFailure: true }`.",
	},
	{
		ID:          "FX010",
		Name:        "missing-reconcile-timeout",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "`Kustomization` or `HelmRelease` omits explicit `spec.timeout`",
		Description: "Missing timeouts let hung hooks or image pulls stall reconciliation queues.",
		Fix:         "Set an explicit `spec.timeout` (e.g. `5m`) on `Kustomization` and `HelmRelease`.",
	},
	{
		ID:          "FX011",
		Name:        "kustomization-missing-wait-or-healthchecks",
		Severity:    SeverityMedium,
		Category:    "availability",
		Title:       "`Kustomization` omits `wait: true` and `healthChecks`",
		Description: "Without `wait: true` or `healthChecks`, Flux marks broken deployments Ready immediately and triggers dependent Kustomizations.",
		Fix:         "Set `spec.wait: true` (or explicit `spec.healthChecks`) on `Kustomization`.",
	},
	{
		ID:          "FX012",
		Name:        "reconciliation-suspended-in-git",
		Severity:    SeverityMedium,
		Category:    "governance",
		Title:       "Flux resource commits `spec.suspend: true` (silently pauses GitOps sync)",
		Description: "Committing `suspend: true` into Git silently halts security patches and drift correction for that workload.",
		Fix:         "Remove `suspend: true` from Git manifests (use temporary `flux suspend` only during active incident response).",
	},
	{
		ID:          "FX013",
		Name:        "aggressive-reconcile-interval",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Sub-minute `spec.interval` (< 1m) risks Git/registry throttling and controller thrash",
		Description: "Polling external repositories every few seconds exhausts GitHub/registry API rate limits and CPU.",
		Fix:         "Use `interval: 5m`–`15m` alongside Flux webhook `Receiver` notifications for instant updates.",
	},
	{
		ID:          "FX014",
		Name:        "deprecated-flux-beta-api",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Deprecated Flux beta API (`v1beta1`/`v1beta2`/`v2beta1`) used instead of GA (`v1`/`v2`)",
		Description: "Flux v2.3+ deprecates beta CRDs in favor of GA `v1` (`GitRepository`, `Kustomization`) and `v2` (`HelmRelease`).",
		Fix:         "Migrate `apiVersion` to `source.toolkit.fluxcd.io/v1`, `kustomize.toolkit.fluxcd.io/v1`, and `helm.toolkit.fluxcd.io/v2`.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
