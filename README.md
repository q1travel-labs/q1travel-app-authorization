# q1travel-app-authorization

奇异旅行（q1Travel）Chrome MV3 扩展统一账号授权 SDK Monorepo，包含可发布包 [`@q1travel/app-authorization`](./packages/app-authorization/README.md)。

## 包含能力

- **OAuth 2.0 授权码 + PKCE (S256)**：面向 Chrome Manifest V3 扩展的统一登录流程
- **REST DPoP (ES256)**：不可导出 P-256 私钥签名与 `navigator.locks` 并发安全令牌轮换
- **分层导出入口**：
  - `@q1travel/app-authorization`：核心协议与类型定义
  - `@q1travel/app-authorization/extension/background`：Service Worker 后台授权运行时
  - `@q1travel/app-authorization/extension/ui`：弹窗/侧栏/选项页授权门面
  - `@q1travel/app-authorization/react`：可选 React `AuthGate` 与 `useAuthSession`
  - `@q1travel/app-authorization/fixtures/errors.json`：冻结错误码夹具

## 文档与变更记录

- 完整接入指南与 API 说明：[`packages/app-authorization/README.md`](./packages/app-authorization/README.md)
- 版本变更日志：[`packages/app-authorization/CHANGELOG.md`](./packages/app-authorization/CHANGELOG.md)

## 本地开发

环境要求：Node.js `>= 24.5.0`、`pnpm@11`。

```sh
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build
pnpm check:pack
```
