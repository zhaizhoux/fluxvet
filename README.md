# fluxvet

Fast, zero-dependency **Flux CD** (`GitRepository`, `HelmRepository`, `OCIRepository`, `Kustomization`, `HelmRelease`) GitOps security, signature-verification, multi-tenancy, and drift linter — built in pure Go 1.22+ with a 0–100 hardening score and Table / JSON / SARIF 2.1.0 output.

## Why fluxvet?

- **Zero dependencies, sub-5ms runs**: Single static Go binary using only the standard library — audits multi-document Flux CD manifests offline in CI/CD before reconciliation.
- **14 high-signal Flux CD rules (`FX001`–`FX014`)**: Catches `insecure: true` registries, missing `serviceAccountName` impersonation (reconciling as cluster-admin!), hardcoded credentials in `HelmRelease.spec.values`, plaintext `http://` source URLs, mutable `branch: main`/`tag: latest`, missing cryptographic `spec.verify` (GPG/Cosign), `HelmRepository.passCredentials: true`, `Kustomization` `force: true` & `prune: false`, missing `HelmRelease` `upgrade.remediation`, missing `timeout:`, missing `wait: true`/`healthChecks`, committed `suspend: true`, aggressive sub-minute `interval:`, and deprecated beta APIs (`v1beta1`/`v1beta2`/`v2beta1`).
- **0–100 Hardening Score & GitHub Code Scanning SARIF 2.1.0**: Supports `--fail-on`, inline `# fluxvet:ignore` suppressions, and stdin (`-`).
- **One-command demo**: Run `fluxvet --demo` with no files needed to inspect all 14 checks.

## Quick Start

```bash
go install github.com/zhaizhoux/fluxvet/cmd/fluxvet@latest

# Try immediately with built-in insecure Flux CD demo
fluxvet --demo

# Audit all Flux manifests in a GitOps repo recursively
fluxvet ./clusters

# Emit SARIF 2.1.0 for GitHub Code Scanning
fluxvet --format sarif --fail-on high ./clusters > fluxvet.sarif

# Pipe manifests from stdin
cat flux.yaml | fluxvet -
```

## Sample Output (`fluxvet --demo --fail-on none`)

```text
FLUX  demo/flux.yaml — hardening score 0/100 [CRITICAL] (20 issue(s))

CRITICAL FX004  demo/flux.yaml:7  GitRepository/app-git uses plaintext `http://` source URL (`url: http://git.example.com/org/app.git`)
         fix: Switch source `url` to `https://`, `ssh://`, or `oci://`.
CRITICAL FX001  demo/flux.yaml:18  HelmRepository/charts sets `insecure: true` disabling TLS verification
         fix: Remove `insecure: true` and mount trusted certificates via `certSecretRef`.
CRITICAL FX002  demo/flux.yaml:21  Kustomization/app-ks omits `spec.serviceAccountName` (reconciles as controller cluster-admin)
         fix: Set `spec.serviceAccountName` to a namespace-scoped least-privilege ServiceAccount.
CRITICAL FX002  demo/flux.yaml:32  HelmRelease/app-hr omits `spec.serviceAccountName` (reconciles as controller cluster-admin)
         fix: Set `spec.serviceAccountName` to a namespace-scoped least-privilege ServiceAccount.
CRITICAL FX003  demo/flux.yaml:39  HelmRelease/app-hr hardcodes credential "dbPassword" in `spec.values`
         fix: Reference Kubernetes Secrets via `valuesFrom: [{ kind: Secret }]` or SOPS/External Secrets.
HIGH     FX006  demo/flux.yaml:1  GitRepository/app-git omits cryptographic `spec.verify` signature verification
         fix: Enable `spec.verify` with GPG keys (`GitRepository`) or Cosign/Notation (`OCIRepository`).
HIGH     FX005  demo/flux.yaml:9  GitRepository/app-git tracks mutable `branch: main` instead of pinned tag/semver/commit
         fix: Pin `ref.semver` / `ref.tag` / `ref.commit` (or `ref.digest` on `OCIRepository`).
HIGH     FX007  demo/flux.yaml:19  HelmRepository/charts enables `passCredentials: true`
         fix: Remove `passCredentials: true` unless every redirect host is explicitly controlled by your organization.
HIGH     FX008  demo/flux.yaml:28  Kustomization/app-ks sets `prune: false` (deleted manifests remain orphaned)
         fix: Set `prune: true` and `force: false` on production `Kustomization` resources.
HIGH     FX008  demo/flux.yaml:29  Kustomization/app-ks enables destructive `force: true` recreation
         fix: Set `prune: true` and `force: false` on production `Kustomization` resources.
HIGH     FX009  demo/flux.yaml:32  HelmRelease/app-hr omits `upgrade.remediation` rollback policy
         fix: Configure `spec.upgrade.remediation: { retries: 3, remediateLastFailure: true }`.
MEDIUM   FX013  demo/flux.yaml:6  GitRepository/app-git sets aggressive sub-minute `interval: 10s`
         fix: Use `interval: 5m`–`15m` alongside Flux webhook `Receiver` notifications for instant updates.
MEDIUM   FX010  demo/flux.yaml:21  Kustomization/app-ks omits `spec.timeout`
         fix: Set an explicit `spec.timeout` (e.g. `5m`) on `Kustomization` and `HelmRelease`.
MEDIUM   FX011  demo/flux.yaml:21  Kustomization/app-ks omits `spec.wait: true` and `spec.healthChecks`
         fix: Set `spec.wait: true` (or explicit `spec.healthChecks`) on `Kustomization`.
MEDIUM   FX012  demo/flux.yaml:27  Kustomization/app-ks commits `suspend: true` halting GitOps reconciliation
         fix: Remove `suspend: true` from Git manifests (use temporary `flux suspend` only during active incident response).
MEDIUM   FX010  demo/flux.yaml:32  HelmRelease/app-hr omits `spec.timeout`
         fix: Set an explicit `spec.timeout` (e.g. `5m`) on `Kustomization` and `HelmRelease`.
LOW      FX014  demo/flux.yaml:1  GitRepository/app-git uses deprecated beta API "source.toolkit.fluxcd.io/v1beta2" (migrate to GA `v1`/`v2`)
         fix: Migrate `apiVersion` to `source.toolkit.fluxcd.io/v1`, `kustomize.toolkit.fluxcd.io/v1`, and `helm.toolkit.fluxcd.io/v2`.
LOW      FX014  demo/flux.yaml:11  HelmRepository/charts uses deprecated beta API "source.toolkit.fluxcd.io/v1beta2" (migrate to GA `v1`/`v2`)
         fix: Migrate `apiVersion` to `source.toolkit.fluxcd.io/v1`, `kustomize.toolkit.fluxcd.io/v1`, and `helm.toolkit.fluxcd.io/v2`.
LOW      FX014  demo/flux.yaml:21  Kustomization/app-ks uses deprecated beta API "kustomize.toolkit.fluxcd.io/v1beta2" (migrate to GA `v1`/`v2`)
         fix: Migrate `apiVersion` to `source.toolkit.fluxcd.io/v1`, `kustomize.toolkit.fluxcd.io/v1`, and `helm.toolkit.fluxcd.io/v2`.
LOW      FX014  demo/flux.yaml:32  HelmRelease/app-hr uses deprecated beta API "helm.toolkit.fluxcd.io/v2beta1" (migrate to GA `v1`/`v2`)
         fix: Migrate `apiVersion` to `source.toolkit.fluxcd.io/v1`, `kustomize.toolkit.fluxcd.io/v1`, and `helm.toolkit.fluxcd.io/v2`.

Summary: 1 file(s) scanned, 20 issue(s) (critical=5 high=6 medium=5 low=4)
```

## Built-in Rules (14)

| ID | Severity | Category | CWE | Summary |
|---|---|---|---|---|
| `FX001` | CRITICAL | tls | CWE-295 | `OCIRepository` / `HelmRepository` sets `insecure: true` |
| `FX002` | CRITICAL | rbac | CWE-250 | `Kustomization` / `HelmRelease` omits `spec.serviceAccountName` |
| `FX003` | CRITICAL | secrets | CWE-798 | Hardcoded secret in `HelmRelease.spec.values` or `url` |
| `FX004` | CRITICAL | tls | CWE-319 | Plaintext `http://` source URL |
| `FX005` | HIGH | supply-chain | CWE-829 | Mutable `branch: main`/`master` or OCI `tag: latest` |
| `FX006` | HIGH | supply-chain | CWE-345 | `GitRepository` / `OCIRepository` omits cryptographic `spec.verify` |
| `FX007` | HIGH | secrets | CWE-200 | `HelmRepository` sets `passCredentials: true` |
| `FX008` | HIGH | drift | — | `Kustomization` sets `force: true` or `prune: false` |
| `FX009` | HIGH | availability | — | `HelmRelease` omits `upgrade.remediation` rollback policy |
| `FX010` | MEDIUM | reliability | — | `Kustomization` / `HelmRelease` omits `spec.timeout` |
| `FX011` | MEDIUM | availability | — | `Kustomization` omits `wait: true` and `healthChecks` |
| `FX012` | MEDIUM | governance | — | Flux resource commits `spec.suspend: true` |
| `FX013` | MEDIUM | reliability | — | Sub-minute `spec.interval` (< 1m) |
| `FX014` | LOW | hygiene | — | Deprecated Flux beta API (`v1beta1`/`v1beta2`/`v2beta1`) |

## License

[MIT](LICENSE) — see [中文文档](README_CN.md).
