# fluxvet

零外部依赖的 **Flux CD**（`GitRepository`、`HelmRepository`、`OCIRepository`、`Kustomization`、`HelmRelease`）GitOps 安全、签名验证、多租户隔离与漂移审计 CLI，纯 Go 1.22+ 标准库实现，内置 0–100 加固评分，支持 Table / JSON / SARIF 2.1.0 输出。

## 核心特性

- **离线多文档审计**：自动发现 `.toolkit.fluxcd.io/` 清单并在同步前拦截安全隐患。
- **14 条高信号规则（`FX001`–`FX014`）**：拦截 `insecure: true`、缺失 `serviceAccountName` 提权、`HelmRelease.values` 明文密钥、明文 `http://`、可变 `branch: main`、缺失 `verify` 签名校验、`passCredentials: true`、`force: true`/`prune: false`、缺失回滚策略、缺失超时与健康检查、提交 `suspend: true`、亚分钟高频轮询与废弃 beta API。
- **CI 原生与行内抑制**：支持 `--format sarif` 对接 GitHub Code Scanning、`--fail-on` 门禁与 `# fluxvet:ignore`。

## 快速开始

```bash
go install github.com/zhaizhoux/fluxvet/cmd/fluxvet@latest
fluxvet --demo
fluxvet --format sarif --fail-on high ./clusters > fluxvet.sarif
```

## 开源协议

[MIT](LICENSE) — 完整规则表见 [README.md](README.md)。
