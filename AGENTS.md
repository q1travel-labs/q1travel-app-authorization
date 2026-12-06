# Agent 协作与验证规范

## 核心规则

- 修改 `src/core` 前，先运行对应的聚焦一致性测试并证明失败，再实现修复并验证通过。
- 派发与执行以清晰目标、完成定义和自动检查为准，不在本文重复已被机检的细则。
- 机检权威位于 `tsconfig.core.json`、`test/agent-rules.test.ts`、`test/build-boundaries.test.ts` 和 `scripts/check-package.mjs`。

## 核心验证命令

```sh
pnpm typecheck && pnpm test && pnpm build && pnpm check:pack
```

## 自治边界

| 档位 | 适用范围 | 执行与审批 | 必过门禁 |
| --- | --- | --- | --- |
| 档位 1 低风险强门禁 | `test/**`、文档注释、`src/core/**` 内部纯函数修复（不改公开类型和错误码） | Agent 端到端闭环，PR 附证据摘要即可 | 本地 4 条验证命令及 `ci.yml`、`gitleaks.yml`、`pr-title.yml` |
| 档位 2 高风险强门禁 | `src/extension/**` 并发/DPoP/存储/状态机、`src/react/**`、`scripts/**`、包依赖升级 | Agent 实现并补反例或属性测试，人审证据与回滚方案 | 档位 1 门禁并核对 `build-boundaries`、`invariants`、`history-properties` 与 `check:pack` 清单 |
| 档位 3 高风险难验证 | 破坏性 `exports`/`files` 变更、`fixtures/errors.json`、OAuth/DPoP/跨端回调契约、发版工作流 | 先写短 Spec 或可运行原型，明确阈值、回滚和 Kill Date，人拍板后再编码 | 档位 1、2 门禁并附上游契约证据与下游四款扩展验收确认 |

## 路由指针

- PR 自治档位、证据摘要与回滚模板见 `.github/pull_request_template.md`。
- Agent 失败任务与复跑台账见 `docs/IMPOSSIBLE.md`，受阻时如实登记，不跳过检查。
- 包架构与四款扩展接入契约见 `README.md` 与 `packages/app-authorization/README.md`。
