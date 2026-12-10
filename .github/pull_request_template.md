<!--
PR 标题规范（Squash 合并后会直接成为 Git 提交记录）：
type(scope): 简洁中文说明 (#议题号)
示例：fix(auth): 修复令牌过期后未跳转登录页 (#123)
常用 type：feat / fix / refactor / chore / docs / test / ci / perf
-->

## 为什么（背景 / 关联议题）
- Closes #

## 改了什么
-

## 验证方式
- [ ] `pnpm typecheck && pnpm test && pnpm build && pnpm check:pack` 通过
- [ ] 已自检 Git diff，无无关改动或调试日志
- 回滚方案（代码 `git revert` 或 npm `dist-tag` / 下游扩展降级路径）：
