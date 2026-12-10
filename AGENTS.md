# Agent 协作与验证规范

## 核心规则

- 修改 `src/core` 前，先运行对应的聚焦一致性测试并证明失败，再实现修复并验证通过。
- 机检权威位于 `tsconfig.core.json`、`test/agent-rules.test.ts`、`test/build-boundaries.test.ts` 和 `scripts/check-package.mjs`，细则不在本文重复。

## 核心验证命令

```sh
pnpm typecheck && pnpm test && pnpm build && pnpm check:pack
```

完整验证由 GitHub Actions 的 `ci.yml` 执行（Node 22.23.1 与 24.5.0 两个矩阵）。

## 约束

- 破坏性 `exports`/`files` 变更、`fixtures/errors.json`、OAuth/DPoP/跨端回调契约和发版工作流的改动，以及任何发版，须所有者批准；PR 附上游契约证据与下游四款扩展的验收确认。
- 改 `src/extension/**`（并发/DPoP/存储/状态机）、`src/react/**`、`scripts/**` 或升级依赖时，补反例或属性测试，并核对 `build-boundaries`、`invariants`、`history-properties` 与 `check:pack` 清单。
- PR 写明回滚方案（代码 `git revert` 或 npm `dist-tag` / 下游扩展降级路径）。

## 路由指针

- 包架构与四款扩展接入契约见 `README.md` 与 `packages/app-authorization/README.md`。
