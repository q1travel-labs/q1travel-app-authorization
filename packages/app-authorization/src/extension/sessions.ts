import { parseIdentity } from '../core/identity.js'
import { AppAuthorizationError, AuthErrorCode, type AuthSession } from '../core/types.js'
import type { oauthClient } from './http.js'
import { SessionRepository, type SessionRecord, type StoredSession } from './storage.js'

export const publicSession = (stored?: StoredSession): AuthSession => stored ? {
  status: 'authenticated', expiresAt: stored.expiresAt, identity: structuredClone(stored.identity),
} : { status: 'signed-out' }

export interface LoginOwner {
  readonly version: string
  readonly publicKey: CryptoKey
}

async function sameLogin(current: StoredSession, owner: LoginOwner) {
  if (current.version === owner.version) return true
  // Rotation keeps the proof key. A subsequent login always creates a different key.
  const [latest, original] = await Promise.all([current.key.publicKey, owner.publicKey].map(key => crypto.subtle.exportKey('jwk', key)))
  return latest.x === original.x && latest.y === original.y
}

export function createSessions(repository: SessionRepository, locks: LockManager,
  oauth: ReturnType<typeof oauthClient>, now: () => number, publish: (session: AuthSession) => void,
  onTokenInvalidated?: () => void) {
  const lockName = 'q1travel.oauth:' + repository.name
  const locked = async <T>(fn: () => Promise<T>): Promise<T> => await locks.request(lockName, fn)
  const renewals = new Map<string, Promise<StoredSession | undefined>>()
  let failureSeq = 0
  let lastRotationFailure: { version: string; error: unknown; seq: number } | undefined

  async function clear() {
    onTokenInvalidated?.()
    try { await repository.clear() }
    finally { publish(publicSession()) }
  }

  async function clearAfterFailure() {
    try { await clear() } catch { /* Preserve the terminal error after notifying observers. */ }
  }

  async function usable(record: SessionRecord | undefined) {
    if (!record) return undefined
    if ('rotating' in record || !record.key?.privateKey || !record.key.publicKey ||
      record.key.privateKey.extractable || !parseIdentity(record.identity) || !Number.isFinite(Date.parse(record.expiresAt))) {
      await clear()
      return undefined
    }
    return record
  }

  async function rotate(previous: StoredSession) {
    const run = (async () => {
      onTokenInvalidated?.()
      // Commit the claim without a usable refresh token before the first network write.
      await repository.write({ rotating: true, version: previous.version })
      try {
        const grant = await oauth.rotate(previous, previous.key)
        const next = { ...previous, ...grant, version: crypto.randomUUID(),
          identity: { ...previous.identity, scopes: previous.identity.scopes.filter((scope) => grant.scopes.includes(scope)) } }
        await repository.write(next)
        lastRotationFailure = undefined
        publish(publicSession(next))
        return next
      } catch (error) {
        // Even if deleting the claim fails, a restarted worker cannot replay the spent token.
        await clearAfterFailure()
        const terminal = error instanceof AppAuthorizationError &&
          [AuthErrorCode.nonceChallenge, AuthErrorCode.oauthInvalidGrant].some((code) => code === error.code)
          ? error
          : new AppAuthorizationError(AuthErrorCode.reauthorizationRequired)
        lastRotationFailure = { version: previous.version, error: terminal, seq: ++failureSeq }
        throw terminal
      }
    })()
    const owned = !renewals.has(previous.version)
    if (owned) renewals.set(previous.version, run)
    try { return await run } finally { if (owned) renewals.delete(previous.version) }
  }

  async function current(force = false) {
    const startSeq = failureSeq
    if (!force && renewals.size === 0) {
      return locked(async () => {
        const latest = await usable(await repository.read())
        if (!latest) {
          if (lastRotationFailure && lastRotationFailure.seq > startSeq) throw lastRotationFailure.error
          return undefined
        }
        if (Date.parse(latest.expiresAt) <= now()) return rotate(latest)
        return latest
      })
    }
    const observed = await repository.read()
    if (!observed) return undefined
    const existing = renewals.get(observed.version)
    if (existing) return existing
    const renew = force || 'rotating' in observed || Date.parse(observed.expiresAt) <= now()
    const operation = locked(async () => {
      const latest = await usable(await repository.read())
      if (!latest) {
        if (lastRotationFailure?.version === observed.version && lastRotationFailure.seq > startSeq) {
          throw lastRotationFailure.error
        }
        return undefined
      }
      if (Date.parse(latest.expiresAt) <= now() || (force && latest.version === observed.version)) return rotate(latest)
      return latest
    })
    if (!renew) return operation
    renewals.set(observed.version, operation)
    try { return await operation } finally { renewals.delete(observed.version) }
  }

  return {
    current,
    async commit(session: StoredSession, signal: AbortSignal, onCommitted: () => void) {
      await locks.request(lockName, { signal }, async () => {
        signal.throwIfAborted()
        await repository.write(session)
        lastRotationFailure = undefined
        onCommitted()
        try { signal.throwIfAborted() } catch (error) { await clearAfterFailure(); throw error }
        publish(publicSession(session))
      })
    },
    async discard(version: string) {
      return locked(async () => {
        const latest = await usable(await repository.read())
        if (latest?.version !== version) return latest
        await clear()
        return undefined
      })
    },
    async identity(signal?: AbortSignal): Promise<AuthSession> {
      const session = await current()
      if (!session) return publicSession()
      try {
        const identity = await oauth.identity(session, session.key, signal)
        return await locked(async () => {
          const latest = await usable(await repository.read())
          if (latest?.version !== session.version) return publicSession(latest)
          const updated = { ...latest, identity }
          if (JSON.stringify(identity) !== JSON.stringify(latest.identity)) {
            await repository.write(updated)
            publish(publicSession(updated))
          }
          return publicSession(updated)
        })
      } catch (error) {
        if (error instanceof AppAuthorizationError && error.code === AuthErrorCode.invalidToken) {
          return publicSession(await this.discard(session.version))
        }
        throw error
      }
    },
    async logout(owner?: LoginOwner) {
      await locked(async () => {
        let current: StoredSession | undefined
        try { current = await usable(await repository.read()) }
        catch (error) { await clearAfterFailure(); throw error }
        if (current && (!owner || await sameLogin(current, owner))) {
          try { await oauth.revoke(current, current.key) }
          catch {
            await clearAfterFailure()
            throw new AppAuthorizationError(AuthErrorCode.revocationUnconfirmed)
          }
          await clear()
        }
        lastRotationFailure = undefined
      })
      return publicSession()
    },
  }
}
