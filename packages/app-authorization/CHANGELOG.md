# Changelog

## 0.5.1

登录协议、公开入口、错误码和已存储的会话格式不变，升级后无需重新登录。

- 修复后台启动时服务异常、随后登录失效时，相邻页签登录持续失败的问题。此前须等后台重启才能重新登录。
- 退出登录时，先等待进行中的登录结束并撤销其授权。远端无法确认时仍返回 `revocation_unconfirmed`。
- 多个调用同时遇到续期失败时，返回同一个错误，不再有部分调用返回退出态。
- React `useAuthSession` 切换 client 并读取成功后，清除上一次的错误。
- 按 RFC 9110 解析 DPoP nonce 质询。拒绝解码后含控制字符的资源路径、重复的 scope，以及带端口的扩展来源地址。登记的 scope 只接受小写字母、数字和 `_ : . -`。
- 数据库连接被关闭或阻塞时不再一直等待。复用连接并缓存签名所需的公钥与令牌摘要，减少重复计算。

## 0.5.0 — 2026-11-28

- 四款扩展同日切换至公开 OAuth 授权码、PKCE S256 与 REST DPoP。新增必填登记字段 `installationId`，支持空业务 scope，回调校验 issuer、state 及精确地址。相邻页签按 client 登记 `https://dashboard.q1lx.com/oauth/callback/<client_id>`。
- 冻结页面与后台的 `login`、`restore`、`refresh`、`logout`、`getIdentity`，以及 `./fixtures/errors.json`。相邻页签回调消息携带 `clientId`、`extensionId` 和 `callbackUrl`。
- 后台在扩展源 IndexedDB 持久化不可导出的 P-256 密钥与令牌。Web Locks 串行刷新，先领用当前 RT，再原子保存轮换结果。读取实际 `expires_in`，退出时提交当前 RT 撤整族。
- 移除旧授权路由、Bearer 会话和 `pathPrefix`。更新扩展后需重新登录。

## 0.4.0 — Breaking

- Configure both `authOrigin` and `apiOrigin` in each environment. Configurations with only the former shared `apiOrigin`, or with the same origin for both roles, fail initialization.
- For production, set `authOrigin` to `https://connect.q1lx.com`, `apiOrigin` to `https://api.q1lx.com` and `pathPrefix` to `''`. Store-bound clients POST to the `contextsUrl` supplied to `AuthorizationContextPort.prepare`.
- Permit both hosts in extension host permissions and CSP `connect-src`. Adjacent-tab clients must register the exact Web `redirectUri` and allow the callback origin in `externally_connectable`.
- Background resource requests reject the five public protocol paths on the API host. Credential-bearing fetches reject redirects.

## 0.3.0 — 2026-10-10

- Add an optional background authorization context port. Bind opaque context to PKCE, persist opt-in pending flows under v2 keys, and check context before exchange and session commit; compensate acquired tokens when commit fails.
- Supply trusted Chrome source metadata to adjacent-tab source resolution, capture the source before startup waits, and reject competing UI sources. Keep facade, session, message and token contracts unchanged.

## 0.2.0 — 2026-10-07

- Add `createAdjacentTabAuthRuntime` with an adjacent authorization tab in the source window and a neutral Web callback message protocol.
- Register external callback, tab-closure and alarm listeners synchronously. Persist PKCE transactions across service-worker suspension; claimed exchanges are never replayed after restart.
- Verify the exact callback origin and URL, top frame, owned tab and state. Keep token exchange and sessions in the SDK, with cancellation fences before session commit.
- Support exact HTTPS Web callbacks and explicitly enabled HTTP loopback callbacks in the opt-in tab runtime. Existing identity flow and Chromium callback validation remain compatible.
- Require consumers to configure a narrowly scoped `externally_connectable` allowlist and the `alarms` permission. No Web page receives SDK tokens.

## 0.1.0 — 2026-09-27

Published to npm at 14:51 UTC from source commit `bdd06eb` using a maintainer's local `npm publish q1travel-app-authorization-0.1.0.tgz --access public --provenance=false`. This release has no npm provenance attestation because npm trusted publishing was not configured and local publishing could not generate provenance.
The tarball had npm shasum `29502bae252c587ebda8fa8d0ef20e75762ce3b6`, with 35 files (15.0 kB packed, 64.2 kB unpacked). `npm view` returned 404 during registry propagation; a later registry readback confirmed the version and shasum.
For subsequent releases, use `.github/workflows/release-provenance.yml`; the repository is public, and an npm trusted publisher must first be configured.

- Publish the neutral `@q1travel/app-authorization` package.
- Add authorization-code login with PKCE, session verification, revocation, and authorized fetch.
- Add the token-free extension facade and optional headless React gate.
- Allow empty and root API path prefixes for unprefixed deployments.
- Gate restored-session reads on startup verification with observable failure and timeout behavior.
- Support Node.js 22 and later for package installation and build tooling.
- Split the extension API into background-only and token-free UI entry points.
- Explicitly restrict session storage to Chrome trusted contexts and document that extension-owned pages share that trust domain.
