import { afterEach, describe, expect, it, vi } from 'vitest'
import { contextTabHarness, defaultConfig as config, key } from './helpers/contextTabFakes.js'
import { grant } from './helpers/oauth.js'
import { resolveAuthConfig } from '../src/core/config.js'
import type { AuthTab } from '../src/extension/tabAuthPorts.js'
import { jsonResponse } from './helpers/fakes.js'

const { redirectUri } = config
const alarmName = 'q1travel.appAuthorization.tabTimeout.v1'
const harness = contextTabHarness

afterEach(() => vi.useRealTimers())

describe('persistent adjacent-tab authorization', () => {
  it('installs wake-up listeners synchronously and creates an adjacent owned tab', async () => {
    const h = harness()
    const runtime = h.create()
    expect(h.chrome).not.toHaveProperty('identity')
    expect(h.external.size).toBe(1)
    expect(h.alarms.size).toBe(1)
    expect(h.removed.size).toBe(1)
    const login = runtime.login()
    await h.started()
    expect(h.chrome.tabs.create).toHaveBeenCalledWith({ url: 'about:blank', windowId: 9, index: 4, openerTabId: 7, active: true })
    expect(await h.dispatch()).toEqual({ ok: true })
    await expect(login).resolves.toMatchObject({ status: 'authenticated' })
    expect(h.fetch).toHaveBeenCalledTimes(2)
    const body = new URLSearchParams(String(h.fetch.mock.calls[0]?.[1]?.body))
    expect(body.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/u)
    expect(h.chrome.tabs.remove).toHaveBeenCalledWith(11)
    expect(h.storage.values[key]).toBeUndefined()
    expect(JSON.stringify(await h.dispatch())).not.toContain(grant.access_token)
    expect(h.fetch).toHaveBeenCalledTimes(2)
  })

  it.each([
    { origin: 'https://evil.example.test' }, { url: redirectUri + '?extra=1' },
    { frameId: 2 }, { tab: { id: 7 } }, { id: 'another-extension' },
  ])('rejects untrusted callback sender %j without spending the code', async (sender) => {
    const h = harness()
    const runtime = h.create()
    const login = runtime.login()
    await h.started()
    const result = await h.dispatch(undefined, sender)
    if (sender.tab) expect(result).toMatchObject({ ok: false })
    else expect(result).toBeUndefined()
    expect(h.fetch).not.toHaveBeenCalled()
    await h.dispatch()
    await login
  })

  it('rejects wrong state and extra callback fields without killing the valid transaction', async () => {
    const h = harness()
    const login = h.create().login()
    await h.started()
    expect(await h.dispatch(`${redirectUri}?code=${'c'.repeat(43)}&state=${'x'.repeat(43)}`)).toMatchObject({ ok: false, error: { code: 'state_mismatch' } })
    expect(await h.dispatch(undefined, {}, { unexpected: true })).toBeUndefined()
    expect(await h.dispatch(undefined, {}, { clientId: 'different' })).toBeUndefined()
    expect(await h.dispatch(undefined, {}, { extensionId: 'different' })).toBeUndefined()
    expect(h.fetch).not.toHaveBeenCalled()
    await h.dispatch()
    await login
  })

  it('deduplicates concurrent login and callback replay', async () => {
    const h = harness()
    const runtime = h.create()
    const a = runtime.login()
    const b = runtime.login()
    expect(a).toBe(b)
    await h.started()
    const replies = await Promise.all([h.dispatch(), h.dispatch()])
    expect(replies).toEqual([expect.objectContaining({ ok: true }), expect.objectContaining({ ok: false })])
    await a
    expect(h.fetch).toHaveBeenCalledTimes(2)
  })

  it('completes authorization after worker restart using only the persisted PKCE transaction', async () => {
    const h = harness()
    void h.create().login()
    await h.started()
    const original = structuredClone(h.storage.values[key]) as { codeVerifier: string }
    const runtime = h.restart()
    expect(h.external.size).toBe(1)
    await runtime.ready()
    expect(await h.dispatch()).toEqual({ ok: true })
    expect(await runtime.restore()).toMatchObject({ status: 'authenticated' })
    const body = new URLSearchParams(String(h.fetch.mock.calls[0]?.[1]?.body))
    expect(body.get('code_verifier')).toBe(original.codeVerifier)
    expect(h.chrome.tabs.create).toHaveBeenCalledOnce()
  })

  it('never replays an exchange claimed before worker termination', async () => {
    const h = harness()
    void h.create().login()
    await h.started()
    h.storage.values[key] = { ...(h.storage.values[key] as object), phase: 'exchanging' }
    await h.restart().ready()
    expect(h.storage.values[key]).toBeUndefined()
    expect(await h.dispatch()).toMatchObject({ ok: false })
    expect(h.fetch).not.toHaveBeenCalled()
  })

  it('cancels when the user closes the exact auth tab', async () => {
    const h = harness()
    const login = h.create().login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'interaction_cancelled' })
    await h.started()
    await h.chrome.tabs.remove(11)
    await rejection
    expect(h.fetch).not.toHaveBeenCalled()
  })

  it('uses a wake-up alarm to expire authorization', async () => {
    const h = harness()
    const login = h.create().login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'interaction_cancelled' })
    await h.started()
    h.setTime(2_001)
    for (const listener of h.alarms) listener({ name: alarmName })
    await rejection
    expect(h.chrome.tabs.remove).toHaveBeenCalledWith(11)
  })

  it('does not steal focus if the auth tab is inactive', async () => {
    const h = harness()
    const login = h.create().login()
    await h.started()
    h.tabs.set(11, { ...h.tabs.get(11)!, active: false })
    await h.dispatch()
    await login
    expect(h.chrome.tabs.update).not.toHaveBeenCalledWith(7, { active: true })
  })

  it('does not close a tab that no longer proves its opener ownership', async () => {
    const h = harness()
    void h.create().login()
    await h.started()
    h.tabs.set(11, { ...h.tabs.get(11)!, openerTabId: 99 })
    await h.restart().ready()
    expect(h.chrome.tabs.remove).not.toHaveBeenCalled()
    expect(h.storage.values[key]).toBeUndefined()
  })

  it('terminates a denied authorization without exchanging a code', async () => {
    const h = harness()
    const login = h.create().login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'authorization_denied' })
    await h.started()
    const transaction = h.storage.values[key] as { state: string }
    expect(await h.dispatch(`${redirectUri}?error=access_denied&state=${transaction.state}&iss=${encodeURIComponent('https://connect.q1lx.com')}`)).toMatchObject({ ok: false, error: { code: 'authorization_denied' } })
    await rejection
    expect(h.storage.values[key]).toBeUndefined()
    expect(h.fetch).not.toHaveBeenCalled()
  })

  it('fences a deferred token response before session commit when logout wins', async () => {
    const h = harness()
    const runtime = h.create()
    const login = runtime.login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'interaction_cancelled' })
    await h.started()
    let release!: (response: Response) => void
    h.fetch.mockImplementationOnce(() => new Promise<Response>((accept) => { release = accept }))
    const callback = h.dispatch()
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce())
    expect(await runtime.logout()).toEqual({ status: 'signed-out' })
    await rejection
    release(jsonResponse({ ...grant, scope: config.scopes.join(' ') }))
    expect(await callback).toMatchObject({ ok: false, error: { code: 'interaction_cancelled' } })
    expect(await runtime.restore()).toEqual({ status: 'signed-out' })
    expect(h.fetch).toHaveBeenCalledTimes(2)
  })

  it('rejects a queued callback when logout starts before its transaction claim', async () => {
    const h = harness()
    const runtime = h.create()
    const login = runtime.login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'interaction_cancelled' })
    await h.started()
    const callback = h.dispatch()
    const logout = runtime.logout()
    await logout
    await rejection
    expect(await callback).toMatchObject({ ok: false })
    expect(h.fetch).not.toHaveBeenCalled()
    expect(await runtime.restore()).toEqual({ status: 'signed-out' })
  })

  it('cancels a hanging tab create and cleans up the exact late-created tab', async () => {
    const h = harness()
    await h.create().ready()
    vi.useFakeTimers()
    let release!: (tab: AuthTab) => void
    h.chrome.tabs.create.mockImplementationOnce(() => new Promise<AuthTab>((accept) => { release = accept }) as never)
    const runtime = h.create({ crypto: { randomBytes: () => new Uint8Array(32), sha256: async () => new Uint8Array(32) } })
    const login = runtime.login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'interaction_cancelled' })
    await vi.waitFor(() => expect(h.chrome.tabs.create).toHaveBeenCalledOnce())
    await vi.advanceTimersByTimeAsync(1_000)
    await rejection
    const tab = { id: 11, windowId: 9, index: 4, active: true, openerTabId: 7 }
    h.tabs.set(11, tab)
    release(tab)
    await vi.advanceTimersByTimeAsync(0)
    expect(h.chrome.tabs.remove).toHaveBeenCalledWith(11)
    expect(h.storage.values[key]).toBeUndefined()
  })


  it('Given dashboard 登记地址 / When 用于 Chromium identity 流程 / Then 拒绝配置', () => {
    expect(() => resolveAuthConfig(config)).toThrowError(expect.objectContaining({ code: 'configuration_invalid' }))
  })

  it('expires a persisted transaction on worker restart without spending its code', async () => {
    const h = harness()
    void h.create().login()
    await h.started()
    h.setTime(2_001)
    await h.restart().ready()
    expect(h.chrome.tabs.remove).toHaveBeenCalledWith(11)
    expect(h.storage.values[key]).toBeUndefined()
    expect(h.fetch).not.toHaveBeenCalled()
  })

  it('fences a deferred exchange immediately when the user closes the authorization tab', async () => {
    const h = harness()
    const runtime = h.create()
    const login = runtime.login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'interaction_cancelled' })
    await h.started()
    let release!: (response: Response) => void
    h.fetch.mockImplementationOnce(() => new Promise<Response>((accept) => { release = accept }))
    const callback = h.dispatch()
    await vi.waitFor(() => expect(h.fetch).toHaveBeenCalledOnce())
    await h.chrome.tabs.remove(11)
    await rejection
    release(jsonResponse({ ...grant, scope: config.scopes.join(' ') }))
    expect(await callback).toMatchObject({ ok: false, error: { code: 'interaction_cancelled' } })
    expect(await runtime.restore()).toEqual({ status: 'signed-out' })
  })

  it('revokes a partially committed session if owned-tab cleanup fails', async () => {
    const h = harness()
    const runtime = h.create()
    const login = runtime.login()
    const rejection = expect(login).rejects.toMatchObject({ code: 'interaction_failed' })
    await h.started()
    h.chrome.tabs.remove.mockRejectedValueOnce(new Error('cleanup failed'))
    expect(await h.dispatch()).toMatchObject({ ok: false })
    await rejection
    expect(await runtime.restore()).toEqual({ status: 'signed-out' })
    expect(h.fetch.mock.calls.map(([url]) => new URL(String(url)).pathname)).toEqual(['/oauth/token', '/v1/identity', '/oauth/revoke'])
  })

})

it('Given 正确 state / When 回调地址、iss 或投递页签不匹配 / Then 拒绝且仍可完成原交易', async () => {
  const h = harness()
  const login = h.create().login()
  await h.started()
  const transaction = h.storage.values[key] as { state: string }
  const query = '?code=fixture&state=' + transaction.state
  const success = query + '&iss=https%3A%2F%2Fconnect.q1lx.com'
  const exact = redirectUri + success
  expect(await h.dispatch(exact, { url: redirectUri })).toBeUndefined()
  for (const invalid of [redirectUri + query, redirectUri + query + '&iss=https://other.test',
    redirectUri + '/' + success, redirectUri.replace('client-v2', 'other-client') + success,
    redirectUri.replace('dashboard', 'DASHBOARD') + success, redirectUri.replace('oauth', 'OAuth') + success,
    redirectUri.replace('client-v2', 'other/../client-v2') + success, exact + '#', exact + '#fragment']) {
    expect(await h.dispatch(invalid)).toMatchObject({ ok: false, error: { code: 'invalid_callback' } })
  }
  const tab = h.tabs.get(11)!
  h.tabs.set(11, { ...tab, openerTabId: 99 })
  expect(await h.dispatch(exact)).toMatchObject({ ok: false, error: { code: 'interaction_failed' } })
  expect(h.storage.values[key]).toEqual(transaction)
  expect(h.chrome.tabs.remove).not.toHaveBeenCalled()
  expect(h.fetch).not.toHaveBeenCalled()
  h.tabs.set(11, tab)
  expect(await h.dispatch(exact)).toEqual({ ok: true })
  expect(await login).toMatchObject({ status: 'authenticated' })
})

it('Given 合法拒绝回调附有说明 / When dashboard 投递 / Then 关闭授权页签且只返回公开错误', async () => {
  const h = harness()
  const login = h.create().login().catch((error: unknown) => error)
  await h.started()
  const { state } = h.storage.values[key] as { state: string }
  const query = new URLSearchParams({ error: 'access_denied', state, iss: 'https://connect.q1lx.com',
    error_description: 'private-detail', error_uri: 'https://example.test/private-detail' })
  const reply = await h.dispatch(redirectUri + '?' + query)
  expect(reply).toMatchObject({ ok: false, error: { code: 'authorization_denied' } })
  expect(await login).toMatchObject({ code: 'authorization_denied' })
  expect(JSON.stringify(reply)).not.toContain('private-detail')
  expect(h.chrome.tabs.remove).toHaveBeenCalledExactlyOnceWith(11)
  expect(h.fetch).not.toHaveBeenCalled()
})

it.each(['before-write', 'after-write', 'revocation-fails', 'rotated', 'new-login'] as const)(
  'Given 回调等待提交 %s / When 期限到达 / Then 回执与登录报告同一终态并撤销当前令牌', async (phase) => {
    const h = harness()
    const runtime = h.create()
    const login = runtime.login().catch((error: unknown) => error)
    await h.started()
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    const publish = vi.fn()
    runtime.onSessionChange(publish)
    let release!: () => void
    const acknowledgement = new Promise<void>((resolve) => { release = resolve })
    const acquire = h.request.getMockImplementation()!
    let waiting = false
    h.request.mockImplementationOnce(async (name, work) => {
      if (phase === 'before-write') {
        waiting = true
        await acknowledgement
        return acquire(name, work)
      }
      const result = await acquire(name, work)
      waiting = true
      await acknowledgement
      return result
    })
    const reply = h.dispatch()
    try {
      await vi.waitFor(() => expect(waiting).toBe(true))
      if (phase !== 'before-write') {
        expect(await h.repository.read()).toHaveProperty('refreshToken', grant.refresh_token)
        expect(publish).toHaveBeenCalledWith(expect.objectContaining({ status: 'authenticated' }))
      }
      if (phase === 'rotated') {
        h.fetch.mockResolvedValueOnce(jsonResponse({ ...grant, refresh_token: 'rotated-refresh' }))
        await runtime.refresh()
      }
      if (phase === 'new-login') await h.seed({ refreshToken: 'other-login' })
      if (phase === 'revocation-fails') h.fetch.mockRejectedValueOnce(new Error('offline'))
      await vi.advanceTimersByTimeAsync(1_000)
      if (phase === 'before-write') release()
      const code = phase === 'revocation-fails' ? 'revocation_unconfirmed' : 'interaction_cancelled'
      expect(await reply).toMatchObject({ ok: false, error: { code } })
      expect(await login).toMatchObject({ code })
      if (phase === 'before-write') expect(publish).not.toHaveBeenCalled()
      else if (phase !== 'new-login') expect(publish).toHaveBeenLastCalledWith({ status: 'signed-out' })
      const revokes = h.fetch.mock.calls.filter(([url]) => String(url).endsWith('/revoke'))
      expect(h.storage.values[key]).toBeUndefined()
      if (phase === 'new-login') {
        expect(revokes).toHaveLength(0)
        expect(await h.repository.read()).toHaveProperty('refreshToken', 'other-login')
        return
      }
      expect(revokes).toHaveLength(1)
      expect(new URLSearchParams(String(revokes[0][1]?.body)).get('token'))
        .toBe(phase === 'rotated' ? 'rotated-refresh' : grant.refresh_token)
      expect(await h.restart().restore()).toEqual({ status: 'signed-out' })
    } finally { release() }
  },
)
