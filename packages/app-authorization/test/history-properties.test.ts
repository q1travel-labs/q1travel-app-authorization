import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { validateAuthorizationCallback } from '../src/core/callback.js'
import { resolveAuthConfig } from '../src/core/config.js'
import { parseIdentity, SCOPE_PATTERN } from '../src/core/identity.js'
import { encodeBase64Url } from '../src/core/pkce.js'
import { AuthErrorCode } from '../src/core/types.js'
import { createProofKey, createSignedFetch } from '../src/extension/dpop.js'
import { resourceRequest } from '../src/extension/http.js'
import { createAuthRuntimeWithDependencies } from '../src/extension/runtime.js'
import { createAdjacentTabAuthRuntimeWithDependencies, TAB_AUTH_CALLBACK } from '../src/extension/tabAuthRuntime.js'
import type { ExternalCallbackListener, TabAuthChromePort } from '../src/extension/tabAuthPorts.js'
import { AUTH_PROTOCOL } from '../src/extension/protocol.js'
import { createChromePort, jsonResponse } from './helpers/fakes.js'
import { browserPorts, callbackFor, config, grant, identity, inspectFetch, installationId } from './helpers/oauth.js'

const packageDirectory = resolve(import.meta.dirname, '..')

/** Deterministic PRNG (Mulberry32) so every property run is reproducible in CI. */
function rng(seed: number) {
  let state = seed >>> 0
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  return {
    int: (max: number) => Math.floor(next() * max),
    bool: () => next() < 0.5,
    pick: <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)],
    shuffle: <T>(items: readonly T[]): T[] => {
      const copy = [...items]
      for (let i = copy.length - 1; i > 0; i--) {
        const j = Math.floor(next() * (i + 1))
        ;[copy[i], copy[j]] = [copy[j], copy[i]]
      }
      return copy
    },
  }
}

describe('historical bug property suite', () => {
  // 1. c3da60c (#8): cold-start revocation race across randomized concurrent read orderings
  it('c3da60c (#8): cold-start verification gates all concurrent reads consistently', async () => {
    const outcomes = ['revoked', 'healthy', 'network', 'server500'] as const
    const ops = ['restore', 'getIdentity', 'authorizedFetch'] as const

    for (let seed = 1; seed <= 24; seed++) {
      const r = rng(seed * 7919)
      const outcome = outcomes[seed % outcomes.length]
      const ports = browserPorts()
      await ports.seed()
      let startupDone = false
      let settledBeforeStartup = 0
      let releaseStartup!: () => void
      const startupStarted = new Promise<void>((resolveStart) => {
        releaseStartup = resolveStart
      })
      let releaseGate!: () => void
      const gate = new Promise<void>((resolveGate) => { releaseGate = resolveGate })

      const fetch = vi.fn<typeof globalThis.fetch>(async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
        if (url.endsWith('/v1/identity') && !startupDone) {
          releaseStartup()
          await gate
          startupDone = true
          if (outcome === 'revoked') return jsonResponse({ error: { code: 'invalid_token' } }, 401)
          if (outcome === 'network') throw new TypeError('offline')
          if (outcome === 'server500') return new Response(null, { status: 503 })
          return jsonResponse(identity)
        }
        if (url.endsWith('/v1/identity')) return jsonResponse(identity)
        return jsonResponse({ ok: true })
      })

      const rt = createAuthRuntimeWithDependencies(config, {
        ...ports, chrome: createChromePort().chrome, fetch, verifyOnStartup: true,
      })
      await startupStarted

      const batch = r.shuffle(ops).slice(0, 2 + r.int(2))
      const promises = batch.map((op) => {
        const p = op === 'restore'
          ? rt.restore()
          : op === 'getIdentity'
            ? rt.getIdentity()
            : rt.authorizedFetch(config.apiOrigin + '/v1/items')
        return p.then(
          (val) => { if (!startupDone) settledBeforeStartup++; return { op, ok: true as const, val } },
          (err) => { if (!startupDone) settledBeforeStartup++; return { op, ok: false as const, err } },
        )
      })

      await new Promise((res) => setTimeout(res, 5))
      expect(settledBeforeStartup, `seed=${seed} outcome=${outcome}`).toBe(0)
      releaseGate()

      const readyOutcome = await rt.ready().then(() => 'ok', (e) => e.code)
      const results = await Promise.all(promises)

      if (outcome === 'revoked') {
        expect(readyOutcome, `seed=${seed}`).toBe('ok')
        for (const item of results) {
          if (item.op === 'authorizedFetch') {
            expect(item.ok, `seed=${seed}`).toBe(false)
            if (!item.ok) expect(item.err).toMatchObject({ code: AuthErrorCode.sessionExpired })
          } else {
            expect(item.ok, `seed=${seed}`).toBe(true)
            if (item.ok) expect(item.val).toEqual({ status: 'signed-out' })
          }
        }
      } else if (outcome === 'healthy') {
        expect(readyOutcome, `seed=${seed}`).toBe('ok')
        for (const item of results) {
          expect(item.ok, `seed=${seed} op=${item.op}`).toBe(true)
        }
      } else {
        expect(readyOutcome, `seed=${seed}`).toBe(
          outcome === 'network' ? AuthErrorCode.networkUnavailable : AuthErrorCode.serverUnavailable,
        )
        // Locally-unexpired session must stay readable via restore() even after transient startup error.
        expect(await rt.restore(), `seed=${seed}`).toMatchObject({ status: 'authenticated' })
      }
    }
  })

  // 2. bdd06eb (#9): UI/React static boundary isolation & TRUSTED_CONTEXTS call ordering
  it('bdd06eb (#9): UI and React graphs stay secret-free and tab runtime sets TRUSTED_CONTEXTS before storage I/O', async () => {
    const readGraph = (entry: string): string[] => {
      const visited = new Set<string>()
      const visit = (file: string) => {
        if (visited.has(file)) return
        visited.add(file)
        const src = readFileSync(file, 'utf8')
        for (const match of src.matchAll(/(?:from\s*|import\s*)['"](\.[^'"]+)['"]/gu)) {
          visit(resolve(dirname(file), match[1].replace(/\.js$/u, '.ts')))
        }
      }
      visit(resolve(packageDirectory, entry))
      return [...visited]
    }
    const forbiddenFiles = ['dpop.ts', 'http.ts', 'runtime.ts', 'sessions.ts', 'storage.ts', 'tabAuthRuntime.ts', 'listener.ts']
    for (const entry of ['src/extension/ui.ts', 'src/react/index.ts']) {
      const files = readGraph(entry)
      for (const file of files) {
        for (const forbidden of forbiddenFiles) {
          expect(file.endsWith('/' + forbidden), `${entry} must not import ${forbidden}`).toBe(false)
        }
      }
    }

    const webConfig = {
      ...config,
      redirectUri: 'https://dashboard.q1lx.com/oauth/callback/' + config.clientId,
    }
    const initialStates: unknown[] = [undefined, null, 'corrupt', { bad: true }]
    for (const initial of initialStates) {
      const order: string[] = []
      const ports = browserPorts(webConfig, true)
      const chrome = {
        runtime: {
          id: installationId,
          onMessage: { addListener() {}, removeListener() {} },
          sendMessage: async () => undefined,
          onMessageExternal: { addListener() {}, removeListener() {} },
        },
        storage: {
          session: {
            setAccessLevel: async (opts: { accessLevel: string }) => { order.push('setAccessLevel:' + opts.accessLevel) },
            get: async () => { order.push('get'); return { 'q1travel.oauth.tabTransaction': initial } },
            set: async () => { order.push('set') },
            remove: async () => { order.push('remove') },
          },
        },
        tabs: {
          create: async () => ({ id: 2, windowId: 1, index: 1, active: true, openerTabId: 1 }),
          get: async () => ({ id: 1, windowId: 1, index: 0, active: true }),
          query: async () => [],
          update: async () => undefined,
          remove: async () => undefined,
          onRemoved: { addListener() {} },
        },
        windows: { get: async () => ({ focused: true }), update: async () => undefined },
        alarms: { create: async () => undefined, clear: async () => true, onAlarm: { addListener() {} } },
      }
      const rt = createAdjacentTabAuthRuntimeWithDependencies(webConfig, {
        chrome, database: ports.database, locks: ports.locks, verifyOnStartup: false,
        getSourceTab: async () => ({ id: 1, windowId: 1, index: 0, active: true }),
        fetch: async () => new Response(null),
      })
      await rt.ready()
      expect(order[0]).toBe('setAccessLevel:TRUSTED_CONTEXTS')
    }
  })

  // 3. def2181 (v0.2.0): npm 11 array vs npm 12 object pack JSON parsing equivalence
  it('def2181 (v0.2.0): check-package parser extracts identical file lists for npm 11 array and npm 12 object JSON', () => {
    const script = readFileSync(resolve(packageDirectory, 'scripts/check-package.mjs'), 'utf8')
    expect(script).toContain('Object.values(JSON.parse(')

    const extract = (jsonText: string): string[] | undefined => {
      const parsed = JSON.parse(jsonText) as Record<string, { files?: Array<{ path: string }> }>
      return Object.values(parsed)[0]?.files?.map((entry) => entry.path)
    }

    const r = rng(20261206)
    const dirs = ['dist/core', 'dist/extension', 'dist/react', 'fixtures']
    const exts = ['.js', '.d.ts', '.json', '.md']
    for (let i = 0; i < 100; i++) {
      const pkgName = (r.bool() ? '@q1travel/' : '') + 'pkg-' + i + (r.bool() ? '-beta.1' : '')
      const count = r.int(25)
      const paths = Array.from({ length: count }, (_, idx) => `${r.pick(dirs)}/f${idx}${r.pick(exts)}`)
      const entry = { name: pkgName, version: `0.${r.int(10)}.${r.int(20)}`, files: paths.map((path) => ({ path })) }
      const npm11 = JSON.stringify([entry])
      const npm12 = JSON.stringify({ [pkgName]: entry })
      expect(extract(npm11), `case=${i}`).toEqual(paths)
      expect(extract(npm12), `case=${i}`).toEqual(paths)
      expect(extract(npm11), `case=${i}`).toEqual(extract(npm12))
    }
  })

  // 4. 3cdb24a & aef428c (v0.2.0/v0.3.0): adjacent-tab randomized event state machine
  it('3cdb24a/aef428c: adjacent-tab state machine exchanges each code at most once and only closes owned tabs', async () => {
    const webConfig = {
      ...config,
      redirectUri: 'https://dashboard.q1lx.com/oauth/callback/' + config.clientId,
      scopes: ['orders:read'],
    }
    const callbackOrigin = new URL(webConfig.redirectUri).origin

    for (let seed = 1; seed <= 10; seed++) {
      const r = rng(seed * 3571)
      let nowMs = 10_000
      const ports = browserPorts(webConfig, true)
      const sessionStore = new Map<string, unknown>()
      const createdOwnedTabs = new Set<number>()
      const tabs = new Map<number, { id: number; windowId: number; index: number; active: boolean; openerTabId?: number; url?: string }>()
      tabs.set(1, { id: 1, windowId: 10, index: 0, active: true })
      tabs.set(999, { id: 999, windowId: 10, index: 5, active: false, openerTabId: 888 }) // foreign tab
      let nextTabId = 20
      const exchangedCodes = new Map<string, number>()
      let externalListeners: ExternalCallbackListener[] = []
      let removedListeners: Array<(id: number) => void> = []
      let alarmListeners: Array<(a: { name: string }) => void> = []
      let lastAuthUrl = ''
      let lastAuthTabId: number | null = null

      const makeChrome = (): TabAuthChromePort => {
        externalListeners = []
        removedListeners = []
        alarmListeners = []
        return {
          runtime: {
            id: installationId,
            onMessage: { addListener() {}, removeListener() {} },
            sendMessage: async () => undefined,
            onMessageExternal: {
              addListener(fn: ExternalCallbackListener) { externalListeners.push(fn) },
              removeListener() {},
            },
          },
          storage: {
            session: {
              get: async (k: string | readonly string[] | null) =>
                typeof k === 'string' ? { [k]: sessionStore.get(k) } : Object.fromEntries(sessionStore),
              set: async (v: Record<string, unknown>) => { for (const [k, val] of Object.entries(v)) sessionStore.set(k, val) },
              remove: async (k: string | readonly string[]) => { for (const key of Array.isArray(k) ? k : [k]) sessionStore.delete(key) },
              setAccessLevel: async () => undefined,
            },
          },
          tabs: {
            create: async (opts: { url: string; windowId: number; index: number; openerTabId: number; active: true }) => {
              const id = nextTabId++
              const tab = { id, ...opts }
              tabs.set(id, tab)
              createdOwnedTabs.add(id)
              lastAuthTabId = id
              return tab
            },
            get: async (id: number) => {
              const t = tabs.get(id)
              if (!t) throw new Error('no tab')
              return t
            },
            query: async () => [...tabs.values()],
            update: async (id: number, opts: { url?: string; active?: true }) => {
              const t = tabs.get(id)
              if (t && opts.url) { t.url = opts.url; lastAuthUrl = opts.url }
            },
            remove: async (id: number) => {
              const t = tabs.get(id)
              // Invariant: SDK must NEVER close a foreign tab.
              expect(createdOwnedTabs.has(id), `seed=${seed} closed unowned tab ${id}`).toBe(true)
              expect(t?.openerTabId, `seed=${seed} closed tab with wrong opener`).toBe(1)
              tabs.delete(id)
              for (const fn of removedListeners) fn(id)
            },
            onRemoved: { addListener(fn: (id: number) => void) { removedListeners.push(fn) } },
          },
          windows: { get: async () => ({ focused: true }), update: async () => undefined },
          alarms: {
            create: async () => undefined,
            clear: async () => true,
            onAlarm: { addListener(fn: (a: { name: string }) => void) { alarmListeners.push(fn) } },
          },
        }
      }

      const fetch = inspectFetch(async (input, init) => {
        const url = String(input)
        if (url.endsWith('/oauth/token')) {
          const code = new URLSearchParams(String(init?.body ?? '')).get('code') ?? ''
          exchangedCodes.set(code, (exchangedCodes.get(code) ?? 0) + 1)
          return jsonResponse({ ...grant, scope: 'orders:read' })
        }
        if (url.endsWith('/v1/identity')) return jsonResponse({ ...identity, scopes: ['orders:read'] })
        if (url.endsWith('/oauth/revoke')) return new Response(null, { status: 200 })
        return new Response(null, { status: 500 })
      })

      let rt = createAdjacentTabAuthRuntimeWithDependencies(webConfig, {
        chrome: makeChrome(),
        database: ports.database,
        locks: ports.locks,
        verifyOnStartup: false,
        now: () => nowMs,
        getSourceTab: async () => ({ id: 1, windowId: 10, index: 0, active: true }),
        fetch,
      })

      const sendCallback = async (forged: boolean) => {
        if (!lastAuthUrl || lastAuthTabId === null) return
        const cbUrl = callbackFor(lastAuthUrl).replace('issued-code', 'code-' + seed + '-' + lastAuthTabId)
        const sender = forged
          ? { origin: 'https://evil.example', url: cbUrl, frameId: 0, tab: { id: 999 } }
          : { origin: callbackOrigin, url: cbUrl, frameId: 0, tab: { id: lastAuthTabId } }
        await new Promise<void>((resolveMsg) => {
          let called = false
          const handled = externalListeners[0]?.({
            type: TAB_AUTH_CALLBACK,
            clientId: webConfig.clientId,
            extensionId: installationId,
            callbackUrl: cbUrl,
          }, sender, () => { called = true; resolveMsg() })
          if (!handled && !called) resolveMsg()
        })
      }

      const inflight: Promise<unknown>[] = []
      const events = ['login', 'forgedCallback', 'validCallback', 'closeForeign', 'closeAuth', 'alarm', 'restart', 'logout'] as const
      for (let step = 0; step < 6; step++) {
        const ev = step === 0 ? 'login' : r.pick(events)
        if (ev === 'login') {
          inflight.push(rt.login().catch(() => undefined))
          await new Promise((res) => setTimeout(res, 15))
        } else if (ev === 'forgedCallback') {
          await sendCallback(true)
        } else if (ev === 'validCallback') {
          await sendCallback(false)
          // Immediately replay the same callback to verify single exchange.
          await sendCallback(false)
        } else if (ev === 'closeForeign') {
          for (const fn of removedListeners) fn(999)
        } else if (ev === 'closeAuth' && lastAuthTabId !== null) {
          const id = lastAuthTabId
          tabs.delete(id)
          for (const fn of removedListeners) fn(id)
        } else if (ev === 'alarm') {
          nowMs += 11 * 60 * 1000
          for (const fn of alarmListeners) fn({ name: 'q1travel.appAuthorization.tabTimeout.v1' })
          await new Promise((res) => setTimeout(res, 10))
        } else if (ev === 'restart') {
          // Simulate MV3 worker restart: old in-memory promises vanish, persisted storage stays.
          inflight.length = 0
          rt = createAdjacentTabAuthRuntimeWithDependencies(webConfig, {
            chrome: makeChrome(),
            database: ports.database,
            locks: ports.locks,
            verifyOnStartup: false,
            now: () => nowMs,
            getSourceTab: async () => ({ id: 1, windowId: 10, index: 0, active: true }),
            fetch,
          })
          await rt.ready()
        } else if (ev === 'logout') {
          await rt.logout()
          expect(await rt.restore(), `seed=${seed} step=${step}`).toEqual({ status: 'signed-out' })
        }
      }
      await rt.logout()
      await Promise.allSettled(inflight)

      for (const [code, count] of exchangedCodes) {
        expect(count, `seed=${seed} code=${code} exchanged more than once`).toBeLessThanOrEqual(1)
      }
    }

    // Competing UI sources must reject the second caller with interaction_cancelled.
    const msgListeners: Array<(m: unknown, s: { id: string; url: string; tab?: { id: number } }, cb: (r: unknown) => void) => unknown> = []
    const ports = browserPorts(webConfig, true)
    const store = new Map<string, unknown>()
    const chrome: TabAuthChromePort = {
      runtime: {
        id: installationId,
        onMessage: { addListener(fn) { msgListeners.push(fn as never) }, removeListener() {} },
        sendMessage: async () => undefined,
        onMessageExternal: { addListener() {}, removeListener() {} },
      },
      storage: {
        session: {
          get: async (k) => typeof k === 'string' ? { [k]: store.get(k) } : Object.fromEntries(store),
          set: async (v) => { for (const [k, val] of Object.entries(v)) store.set(k, val) },
          remove: async (k) => { for (const key of Array.isArray(k) ? k : [k]) store.delete(key) },
          setAccessLevel: async () => undefined,
        },
      },
      tabs: {
        create: async () => ({ id: 2, windowId: 1, index: 1, active: true, openerTabId: 1 }),
        get: async () => ({ id: 1, windowId: 1, index: 0, active: true }),
        query: async () => [{ id: 2, windowId: 1, index: 1, active: true, openerTabId: 1 }],
        update: async () => undefined,
        remove: async () => undefined,
        onRemoved: { addListener() {} },
      },
      windows: { get: async () => ({ focused: true }), update: async () => undefined },
      alarms: { create: async () => undefined, clear: async () => true, onAlarm: { addListener() {} } },
    }
    const rt = createAdjacentTabAuthRuntimeWithDependencies(webConfig, {
      chrome, database: ports.database, locks: ports.locks, verifyOnStartup: false,
      getSourceTab: async (src) => ({ id: src?.tabId ?? 1, windowId: 1, index: 0, active: true }),
      fetch: async () => new Response(null),
    })
    const sendLogin = (tabId: number, requestId: string) => new Promise<Record<string, unknown>>((resolveMsg) => {
      msgListeners[0](
        { protocol: AUTH_PROTOCOL, requestId, action: 'login' },
        { id: installationId, url: `chrome-extension://${installationId}/popup.html`, tab: { id: tabId } },
        (resp) => resolveMsg(resp as Record<string, unknown>),
      )
    })
    const first = sendLogin(1, 'req-1')
    const second = await sendLogin(2, 'req-2')
    expect(second).toMatchObject({ ok: false, error: { code: AuthErrorCode.interactionCancelled } })
    await rt.logout()
    await first
  })

  // 5. 929a76a (v0.4.0): split-origin & resourceRequest fuzz properties
  it('929a76a (v0.4.0): resolveAuthConfig and resourceRequest enforce origin, scope, path, and header invariants', () => {
    const r = rng(929760)
    const validOrigins = [
      'https://connect.q1lx.com', 'https://api.q1lx.com', 'https://auth.example.test:8443',
      'https://res.example.test', 'http://localhost:3001', 'http://127.0.0.1:3002',
    ]
    const invalidOrigins = [
      '', 'https://api.q1lx.com/', 'https://api.q1lx.com/v1', 'https://api.q1lx.com?a=1',
      'https://api.q1lx.com#x', 'https://user:pass@api.q1lx.com', 'https://api.q1lx.com.',
      'http://api.q1lx.com', 'ftp://localhost:21', 'https://API.Q1LX.COM',
    ]

    for (let i = 0; i < 150; i++) {
      const allowLoopback = r.bool()
      const authOrigin = r.bool() ? r.pick(validOrigins) : r.pick(invalidOrigins)
      const apiOrigin = r.bool() ? r.pick(validOrigins) : r.pick(invalidOrigins)
      const scopes = r.pick([
        [], ['orders:read'], ['orders.v1:read', 'items_2:write'],
        ['Orders:Read'], ['orders:read', 'orders:read'], ['a'.repeat(129)], ['bad scope'],
      ])
      const candidate = { ...config, authOrigin, apiOrigin, scopes, allowInsecureLoopback: allowLoopback }
      const isOkOrigin = (o: string) =>
        validOrigins.includes(o) && (o.startsWith('https://') || allowLoopback)
      const shouldPass =
        isOkOrigin(authOrigin) && isOkOrigin(apiOrigin) && authOrigin !== apiOrigin &&
        new Set(scopes).size === scopes.length && scopes.every((s) => SCOPE_PATTERN.test(s))

      if (shouldPass) {
        const res = resolveAuthConfig(candidate)
        expect(res.tokenUrl.startsWith(authOrigin + '/')).toBe(true)
        expect(res.identityUrl.startsWith(apiOrigin + '/')).toBe(true)
        expect(res.apiOrigin).toBe(apiOrigin)
      } else {
        expect(() => resolveAuthConfig(candidate))
          .toThrowError(expect.objectContaining({ code: AuthErrorCode.configurationInvalid }))
      }
    }

    const apiOrigin = 'https://api.q1lx.com'
    const safeSegments = ['orders', 'items-1', 'v2_test', '100%25', 'a%20b']
    const badUrls = [
      'https://connect.q1lx.com/v1/orders',
      apiOrigin + '/oauth/token',
      apiOrigin + '/v1/../oauth/token',
      apiOrigin + '/v1/%2e%2e/oauth/token',
      apiOrigin + '/v1/a%2fb',
      apiOrigin + '/v1/a%5cb',
      apiOrigin + '/v1/a%252fb',
      apiOrigin + '/v1/a%00b',
      apiOrigin + '/v1/a%0d%0ab',
      apiOrigin + '/v1/a%7fb',
      ' ' + apiOrigin + '/v1/orders',
      'https://u:p@api.q1lx.com/v1/orders',
    ]
    for (let i = 0; i < 120; i++) {
      if (r.bool()) {
        const segCount = 1 + r.int(3)
        const path = '/v1/' + Array.from({ length: segCount }, () => r.pick(safeSegments)).join('/')
        const query = r.bool() ? '?a=1&b=2' : ''
        const req = resourceRequest(apiOrigin + path + query, {
          method: r.pick(['GET', 'POST', 'DELETE']),
          redirect: 'follow',
          credentials: 'include',
          headers: { 'X-Custom': 'ok' },
        }, apiOrigin)
        expect(new URL(req.url).origin).toBe(apiOrigin)
        expect(new URL(req.url).pathname.startsWith('/v1/')).toBe(true)
        expect(req.redirect).toBe('error')
        expect(req.credentials).toBe('omit')
        expect(req.headers.has('authorization')).toBe(false)
        expect(req.headers.has('dpop')).toBe(false)
      } else {
        const useBadHeader = r.bool()
        const url = useBadHeader ? apiOrigin + '/v1/orders' : r.pick(badUrls)
        const headers: Record<string, string> = useBadHeader
          ? { [r.pick(['Authorization', 'authorization', 'DPoP', 'dpop'])]: 'x' }
          : {}
        expect(() => resourceRequest(url, { headers }, apiOrigin))
          .toThrowError(expect.objectContaining({ code: AuthErrorCode.requestNotAllowed }))
      }
    }
  })

  // 6. e762219 (v0.5.0): DPoP retry bound, AS/RS nonce isolation, single-flight rotation, crash-no-replay & core bijection
  it('e762219 (v0.5.0): DPoP retry bound <= 2, nonce isolation, single-flight rotation, crash-no-replay, and base64url bijection', async () => {
    // 6a: encodeBase64Url exact bijection for lengths 0..128 + random sizes
    const r = rng(505050)
    for (let len = 0; len <= 128; len++) {
      const buf = Uint8Array.from({ length: len }, () => r.int(256))
      const encoded = encodeBase64Url(buf)
      expect(encoded).toMatch(/^[A-Za-z0-9_-]*$/u)
      expect(encoded.length).toBe(Math.floor((len * 4 + 2) / 3))
      expect(Uint8Array.from(Buffer.from(encoded, 'base64url'))).toEqual(buf)
    }

    // 6b: validateAuthorizationCallback rejects any non-exact key set or fragment
    const state = 's'.repeat(43)
    const issuer = 'https://connect.q1lx.com'
    for (let i = 0; i < 40; i++) {
      const extra = r.pick(['#frag', '&extra=1', '&code=dup', '&state=dup', '&iss=dup'])
      const bad = `${config.redirectUri}?code=abc&state=${state}&iss=${encodeURIComponent(issuer)}${extra}`
      expect(() => validateAuthorizationCallback(bad, config.redirectUri, state, issuer))
        .toThrowError(expect.objectContaining({ code: AuthErrorCode.invalidCallback }))
    }

    // 6c: DPoP max 2 attempts & AS/RS nonce isolation
    const key = await createProofKey()
    const seenJti = new Set<string>()
    for (let trial = 0; trial < 20; trial++) {
      const server = r.pick(['as', 'rs'] as const)
      const challengeCount = r.int(4) // 0..3 consecutive challenges
      const includeNonce = r.bool()
      let calls = 0
      const observedNonces: Array<string | undefined> = []
      const send = createSignedFetch(async (input, init) => {
        calls++
        const hdr = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
        const jwt = hdr.get('DPoP')!
        const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString())
        expect(seenJti.has(payload.jti)).toBe(false)
        seenJti.add(payload.jti)
        observedNonces.push(payload.nonce)
        if (calls <= challengeCount) {
          const nonceHdr: Record<string, string> = includeNonce ? { 'DPoP-Nonce': `${server}-n-${trial}-${calls}` } : {}
          return server === 'as'
            ? Response.json({ error: 'use_dpop_nonce' }, { status: 400, headers: nonceHdr })
            : new Response(null, { status: 401, headers: { ...nonceHdr, 'WWW-Authenticate': 'DPoP error="use_dpop_nonce"' } })
        }
        return new Response(null, { status: 200 })
      }, Date.now)

      const res = await send(server, key, new Request(config.apiOrigin + '/v1/orders'), server === 'rs' ? 'at' : undefined)
        .then((resp) => ({ ok: true as const, status: resp.status }), (err) => ({ ok: false as const, code: err.code }))

      expect(calls, `trial=${trial}`).toBeLessThanOrEqual(2)
      if (challengeCount === 0) {
        expect(res).toEqual({ ok: true, status: 200 })
        expect(calls).toBe(1)
      } else if (challengeCount === 1 && includeNonce) {
        expect(res).toEqual({ ok: true, status: 200 })
        expect(calls).toBe(2)
        expect(observedNonces[1]).toBe(`${server}-n-${trial}-1`)
      } else {
        expect(res).toEqual({ ok: false, code: AuthErrorCode.nonceChallenge })
        expect(calls).toBe(includeNonce ? 2 : 1)
      }
    }

    // 6d: single-flight rotation + crash mid-rotation never replays spent RT
    for (let trial = 0; trial < 15; trial++) {
      const ports = browserPorts()
      await ports.seed({ expiresAt: new Date(1000).toISOString() })
      const shouldFail = r.bool()
      const concurrency = 2 + r.int(4)
      let rotateCalls = 0
      const rt = createAuthRuntimeWithDependencies(config, {
        ...ports, chrome: createChromePort().chrome, verifyOnStartup: false, now: () => 2000,
        fetch: async () => {
          rotateCalls++
          await new Promise((res) => setTimeout(res, 10))
          if (shouldFail) throw new TypeError('down')
          return jsonResponse({ ...grant, refresh_token: 'rotated-' + trial })
        },
      })
      const outcomes = await Promise.allSettled(Array.from({ length: concurrency }, () => rt.restore()))
      expect(rotateCalls, `trial=${trial}`).toBe(1)
      if (shouldFail) {
        for (const o of outcomes) {
          expect(o.status).toBe('rejected')
          if (o.status === 'rejected') expect(o.reason).toMatchObject({ code: AuthErrorCode.reauthorizationRequired })
        }
      } else {
        for (const o of outcomes) {
          expect(o.status).toBe('fulfilled')
          if (o.status === 'fulfilled') expect(o.value).toMatchObject({ status: 'authenticated' })
        }
      }

      // Crash-no-replay: leave { rotating: true } claim in IDB, restart worker, verify 0 network calls.
      await ports.repository.write({ rotating: true, version: 'crashed-' + trial })
      const replayFetch = vi.fn(async () => new Response(null, { status: 200 }))
      const restarted = createAuthRuntimeWithDependencies(config, {
        ...ports, chrome: createChromePort().chrome, verifyOnStartup: false, fetch: replayFetch,
      })
      expect(await restarted.restore()).toEqual({ status: 'signed-out' })
      expect(replayFetch).not.toHaveBeenCalled()
    }

    // 6e: parseIdentity rejects malformed shapes across generated mutations
    for (const bad of [null, undefined, 42, 'str', [], { ...identity, extra: 1 },
      { ...identity, user: 'usr_INVALID' }, { ...identity, organization: 'org_short' },
      { ...identity, store_ids: ['str_bad'] }, { ...identity, scopes: ['UPPER'] }]) {
      expect(parseIdentity(bad)).toBeNull()
    }
  })
})
