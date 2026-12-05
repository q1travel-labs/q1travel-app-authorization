import React from 'react'
import TestRenderer, { act } from 'react-test-renderer'
import { describe, expect, it } from 'vitest'
import { resolveAuthConfig } from '../src/core/config.js'
import { parseIdentity } from '../src/core/identity.js'
import { AppAuthorizationError, AuthErrorCode } from '../src/core/types.js'
import { createProofKey, createSignedFetch } from '../src/extension/dpop.js'
import { oauthClient, resourceRequest } from '../src/extension/http.js'
import { createAuthRuntimeWithDependencies } from '../src/extension/runtime.js'
import { isTrustedExtensionSender } from '../src/extension/sender.js'
import { SessionRepository, sessionNamespace } from '../src/extension/storage.js'
import { createAdjacentTabAuthRuntimeWithDependencies } from '../src/extension/tabAuthRuntime.js'
import { AuthGate } from '../src/react/index.js'
import { createChromePort, jsonResponse } from './helpers/fakes.js'
import { browserPorts, callbackFor, config, grant, identity, installationId } from './helpers/oauth.js'

const webConfig = {
  ...config,
  redirectUri: 'https://dashboard.q1lx.com/oauth/callback/' + config.clientId,
  scopes: ['orders:read'],
}

describe('implicit invariants conformance', () => {
  it('CE-1: adjacent-tab login recovers after cold-start verifyOnStartup network failure', async () => {
    const ports = browserPorts(webConfig, true)
    await ports.seed()
    const store = new Map<string, unknown>()
    let online = false
    let openedAuthUrl = ''
    let notifyOpened!: () => void
    const opened = new Promise<void>((r) => { notifyOpened = r })
    const chrome = {
      runtime: {
        id: installationId,
        onMessage: { addListener() {}, removeListener() {} },
        sendMessage: async () => undefined,
        onMessageExternal: { addListener() {}, removeListener() {} },
      },
      storage: {
        session: {
          get: async (k: string | readonly string[] | null) =>
            typeof k === 'string' ? { [k]: store.get(k) } : Object.fromEntries(store),
          set: async (v: Record<string, unknown>) => { for (const [k, val] of Object.entries(v)) store.set(k, val) },
          remove: async (k: string | readonly string[]) => { for (const key of Array.isArray(k) ? k : [k]) store.delete(key) },
          setAccessLevel: async () => undefined,
        },
      },
      tabs: {
        create: async () => ({ id: 2, windowId: 1, index: 1, active: true, openerTabId: 1 }),
        get: async () => ({ id: 1, windowId: 1, index: 0, active: true }),
        query: async () => [{ id: 2, windowId: 1, index: 1, active: true, openerTabId: 1 }],
        update: async (_id: number, opts?: { url?: string }) => { if (opts?.url) { openedAuthUrl = opts.url; notifyOpened() } },
        remove: async () => undefined,
        onRemoved: { addListener() {} },
      },
      windows: { get: async () => ({ focused: true }), update: async () => undefined },
      alarms: { create: async () => undefined, clear: async () => true, onAlarm: { addListener() {} } },
    }

    const rt = createAdjacentTabAuthRuntimeWithDependencies(webConfig, {
      chrome,
      database: ports.database,
      locks: ports.locks,
      verifyOnStartup: true,
      getSourceTab: async () => ({ id: 1, windowId: 1, index: 0, active: true }),
      fetch: async () => {
        if (!online) throw new TypeError('offline')
        return new Response(null, { status: 200 })
      },
    })
    await expect(rt.ready()).rejects.toMatchObject({ code: AuthErrorCode.networkUnavailable })
    online = true
    const loginResult = rt.login().then(() => 'ok', (e) => e)
    await opened
    expect(openedAuthUrl).toContain('/oauth/authorize')
    await rt.logout()
    expect(await loginResult).toMatchObject({ code: AuthErrorCode.interactionCancelled })
  })

  it('CE-2: parseIdentity rejects arrays and prototype-inherited keys masking extra own keys', () => {
    const arr = Object.assign([], identity)
    expect(parseIdentity(arr)).toBeNull()
    const protoMasked = Object.assign(Object.create({ store_ids: null }), {
      object: 'identity',
      principal_type: 'user',
      user: identity.user,
      organization: identity.organization,
      scopes: [],
      extra: 'injected',
    })
    expect(parseIdentity(protoMasked)).toBeNull()
  })

  it('CE-3: resourceRequest rejects percent-encoded control characters (%00, %0d%0a, %7f)', () => {
    for (const bad of [
      config.apiOrigin + '/v1/orders%00',
      config.apiOrigin + '/v1/orders%0d%0a',
      config.apiOrigin + '/v1/orders%7f',
    ]) {
      expect(() => resourceRequest(bad, {}, config.apiOrigin))
        .toThrowError(expect.objectContaining({ code: AuthErrorCode.requestNotAllowed }))
    }
  })

  it('CE-4: DPoP WWW-Authenticate handles RFC 9110 quoted-pair and rejects bare-scheme comma bleed', async () => {
    const key = await createProofKey()
    const run = async (header: string) => {
      let calls = 0
      const send = createSignedFetch(async () => {
        calls++
        return calls === 1
          ? new Response(null, { status: 401, headers: { 'WWW-Authenticate': header, 'DPoP-Nonce': 'n1' } })
          : new Response(null, { status: 200 })
      }, Date.now)
      await send('rs', key, new Request(config.apiOrigin + '/v1/identity'))
      return calls === 2
    }
    expect(await run('DPoP error="use\\_dpop\\_nonce"')).toBe(true)
    expect(await run('DPoP, error="use_dpop_nonce"')).toBe(false)
  })

  it('CE-5: resolveAuthConfig and parseIdentity agree on valid scope syntax', () => {
    expect(() => resolveAuthConfig({ ...config, scopes: ['Orders:Read'] }))
      .toThrowError(expect.objectContaining({ code: AuthErrorCode.configurationInvalid }))
    expect(resolveAuthConfig({ ...config, scopes: ['orders.v1:read'] }).scopes).toEqual(['orders.v1:read'])
    expect(parseIdentity({ ...identity, scopes: ['orders.v1:read'] })?.scopes).toEqual(['orders.v1:read'])
    expect(parseIdentity({ ...identity, scopes: ['a'.repeat(129)] })).toBeNull()
  })

  it('CE-6: oauthClient.token rejects duplicate scopes', async () => {
    const resolved = resolveAuthConfig({ ...config, scopes: ['orders:read'] })
    const signed = createSignedFetch(
      async () => jsonResponse({ ...grant, scope: 'orders:read orders:read' }),
      Date.now,
    )
    await expect(oauthClient(resolved, signed, Date.now).exchange('c', 'v', await createProofKey()))
      .rejects.toMatchObject({ code: AuthErrorCode.responseInvalid })
  })

  it('CE-7: concurrent restore() calls crossing expiresAt boundary share renewal failure', async () => {
    const ports = browserPorts()
    await ports.seed({ expiresAt: new Date(1000).toISOString() })
    let clock = 999
    let rotateEntered!: () => void
    const inRotate = new Promise<void>((r) => { rotateEntered = r })
    let releaseRotate!: () => void
    let tail = Promise.resolve()
    const locks = {
      request(_name: string, a: unknown, b?: unknown) {
        const fn = (typeof a === 'function' ? a : b) as (lock: Lock | null) => Promise<unknown>
        const run = tail.then(() => { clock = 1001; return fn(null) })
        tail = run.then(() => undefined, () => undefined)
        return run
      },
    } as LockManager
    const rt = createAuthRuntimeWithDependencies(config, {
      chrome: createChromePort().chrome,
      database: ports.database,
      locks,
      verifyOnStartup: false,
      now: () => clock,
      fetch: async () => {
        rotateEntered()
        await new Promise<void>((r) => { releaseRotate = r })
        throw new TypeError('network down')
      },
    })
    const p1 = rt.restore()
    await inRotate
    const p2 = rt.restore()
    await new Promise((r) => setTimeout(r, 15))
    releaseRotate()
    const [r1, r2] = await Promise.allSettled([p1, p2])
    expect(r1.status).toBe('rejected')
    expect(r2.status).toBe('rejected')
    expect((r1 as PromiseRejectedResult).reason).toMatchObject({ code: AuthErrorCode.reauthorizationRequired })
    expect((r2 as PromiseRejectedResult).reason).toMatchObject({ code: AuthErrorCode.reauthorizationRequired })
  })

  it('CE-8: logout() waits for in-flight login grant revocation and surfaces revocation_unconfirmed', async () => {
    const ports = browserPorts()
    let notifyIdentity!: () => void
    const inIdentity = new Promise<void>((r) => { notifyIdentity = r })
    let notifyRevoke!: () => void
    const inRevoke = new Promise<void>((r) => { notifyRevoke = r })
    let releaseRevoke!: () => void
    const rt = createAuthRuntimeWithDependencies(config, {
      ...ports,
      chrome: createChromePort().chrome,
      verifyOnStartup: false,
      launcher: { launch: async (url) => callbackFor(url) },
      fetch: async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
        if (url.endsWith('/oauth/token')) return jsonResponse(grant)
        if (url.endsWith('/v1/identity')) { notifyIdentity(); return await new Promise<Response>(() => {}) }
        if (url.endsWith('/oauth/revoke')) {
          notifyRevoke()
          await new Promise<void>((r) => { releaseRevoke = r })
          throw new TypeError('revoke network failed')
        }
        return new Response(null, { status: 500 })
      },
    })
    const loginResult = rt.login().then(() => 'ok', (e) => e)
    await inIdentity
    const logoutP = rt.logout()
    await inRevoke
    releaseRevoke()
    await expect(logoutP).rejects.toMatchObject({ code: AuthErrorCode.revocationUnconfirmed })
    expect(await loginResult).toMatchObject({ code: AuthErrorCode.revocationUnconfirmed })
  })

  it('CE-9: React AuthGate clears stale error when switching to a healthy client', async () => {
    const badClient = {
      getIdentity: async () => { throw new AppAuthorizationError(AuthErrorCode.networkUnavailable) },
      onSessionChange: () => () => {},
    }
    const goodClient = {
      getIdentity: async () => ({
        status: 'authenticated' as const,
        expiresAt: '2099-01-01T00:00:00.000Z',
        identity,
      }),
      onSessionChange: () => () => {},
    }
    let renderer!: TestRenderer.ReactTestRenderer
    await act(async () => {
      renderer = TestRenderer.create(React.createElement(AuthGate, {
        client: badClient, loading: 'LOADING', signedOut: 'OUT', failed: (e) => 'ERR:' + e.code, children: 'AUTHENTICATED',
      }))
      await Promise.resolve()
    })
    expect(renderer.toJSON()).toBe('ERR:network_unavailable')
    await act(async () => {
      renderer.update(React.createElement(AuthGate, {
        client: goodClient, loading: 'LOADING', signedOut: 'OUT', failed: (e) => 'ERR:' + e.code, children: 'AUTHENTICATED',
      }))
      await Promise.resolve()
    })
    expect(renderer.toJSON()).toBe('AUTHENTICATED')
  })

  it('CE-10: SessionRepository rejects with storage_unavailable on open.onblocked and tx.onerror', async () => {
    const blockedDb = {
      open() {
        const req = {} as IDBOpenDBRequest
        setTimeout(() => req.onblocked?.(new Event('blocked') as IDBVersionChangeEvent), 5)
        return req
      },
    } as unknown as IDBFactory
    const repo = new SessionRepository(sessionNamespace(resolveAuthConfig(config)), blockedDb)
    await expect(repo.read()).rejects.toMatchObject({ code: AuthErrorCode.storageUnavailable })

    const erroredTxDb = {
      open() {
        const req = {} as IDBOpenDBRequest
        const fakeDb = {
          close() {},
          transaction() {
            const tx = {
              objectStore: () => ({ get: () => ({}) }) as unknown as IDBObjectStore,
            } as unknown as IDBTransaction
            setTimeout(() => tx.onerror?.(new Event('error')), 5)
            return tx
          },
        }
        setTimeout(() => {
          ;(req as { result: unknown }).result = fakeDb
          req.onsuccess?.(new Event('success'))
        }, 5)
        return req
      },
    } as unknown as IDBFactory
    const repo2 = new SessionRepository(sessionNamespace(resolveAuthConfig(config)), erroredTxDb)
    await expect(repo2.read()).rejects.toMatchObject({ code: AuthErrorCode.storageUnavailable })
  })

  it('SessionRepository closes and resets persistent handle on db.onversionchange, then reopens cleanly', async () => {
    let opens = 0
    let closes = 0
    let currentDb: { onversionchange: (() => void) | null } | undefined
    const versionedDb = {
      open() {
        opens++
        const req = {} as IDBOpenDBRequest
        const db = {
          onversionchange: null as (() => void) | null,
          onclose: null as (() => void) | null,
          onabort: null as (() => void) | null,
          close() { closes++ },
          transaction() {
            const request = { result: undefined }
            const tx = {
              oncomplete: null as (() => void) | null,
              onabort: null as (() => void) | null,
              onerror: null as (() => void) | null,
              objectStore: () => ({ get: () => request }),
            }
            setTimeout(() => tx.oncomplete?.(), 0)
            return tx
          },
        }
        currentDb = db
        setTimeout(() => {
          ;(req as { result: unknown }).result = db
          req.onsuccess?.(new Event('success'))
        }, 0)
        return req
      },
    } as unknown as IDBFactory

    const repo = new SessionRepository(sessionNamespace(resolveAuthConfig(config)), versionedDb)
    await repo.read()
    await repo.read()
    expect(opens).toBe(1)
    expect(closes).toBe(0)
    currentDb?.onversionchange?.()
    expect(closes).toBe(1)
    await repo.read()
    expect(opens).toBe(2)
  })

  it('CE-11: isTrustedExtensionSender rejects chrome-extension URLs with an explicit port', () => {
    expect(isTrustedExtensionSender({
      id: installationId,
      origin: `chrome-extension://${installationId}`,
      url: `chrome-extension://${installationId}:8080/popup.html`,
    }, installationId)).toBe(false)
  })
})
