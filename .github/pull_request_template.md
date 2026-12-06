<!--
PR 标题规范（Squash 合并后会直接成为 Git 提交记录）：
type(scope): 简洁中文说明 (#议题号)
示例：fix(auth): 修复令牌过期后未跳转登录页 (#123)
常用 type：feat / fix / refactor / chore / docs / test / ci / perf
-->

## 为什么（背景 / 关联议题）
- Closes #
- 自治档位（见 `AGENTS.md`）：`[ ] 档位 1` / `[ ] 档位 2` / `[ ] 档位 3（附 Spec 或原型链接）`

## 改了什么
-

## 验证方式
- [ ] `pnpm typecheck && pnpm test && pnpm build && pnpm check:pack` 通过
- [ ] 已自检 Git diff，无无关改动或调试日志
- 证据摘要（测试数、关键检查输出、`src/core` 红转绿或 `check:pack` 49 文件核对结果）：
- 回滚方案（代码 `git revert` 或 npm `dist-tag` / 下游扩展降级路径）：
- 实验阈值与 Kill Date（非实验性改动填"无"；实验改动写明保留指标阈值与默认淘汰日期）：
