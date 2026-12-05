import type { ResolvedAuthConfig } from '../core/config.js'
import type { AuthIdentity } from '../core/types.js'
import { AppAuthorizationError, AuthErrorCode } from '../core/types.js'

export interface StoredTransaction {
  readonly state: string
  readonly codeVerifier: string
  readonly authorizationContextToken?: string
}

export interface TokenGrant {
  readonly accessToken: string
  readonly refreshToken: string
  readonly expiresAt: string
  readonly scopes: readonly string[]
}

export interface StoredSession extends TokenGrant {
  readonly key: CryptoKeyPair
  readonly version: string
  readonly identity: AuthIdentity
}

export type SessionRecord = StoredSession | { readonly rotating: true; readonly version: string }
const unavailable = () => new AppAuthorizationError(AuthErrorCode.storageUnavailable)

export function sessionNamespace(config: Pick<ResolvedAuthConfig, 'tokenUrl' | 'identityUrl' | 'clientId' | 'redirectUri' | 'scopes'>) {
  return JSON.stringify([config.tokenUrl, config.identityUrl, config.clientId, config.redirectUri, [...config.scopes].sort()])
}

export class SessionRepository {
  private connection: Promise<IDBDatabase> | undefined
  constructor(readonly name: string, private readonly database: IDBFactory) {}

  private open(): Promise<IDBDatabase> {
    if (this.connection) return this.connection
    const opening = new Promise<IDBDatabase>((resolve, reject) => {
      const open = this.database.open('q1travel.oauth', 1)
      open.onupgradeneeded = () => {
        if (!open.result.objectStoreNames?.contains('sessions')) {
          open.result.createObjectStore('sessions')
        }
      }
      open.onsuccess = () => {
        const db = open.result
        const release = () => {
          if (this.connection === opening) this.connection = undefined
        }
        db.onversionchange = () => {
          release()
          db.close()
        }
        db.onclose = release
        db.onabort = release
        resolve(db)
      }
      const fail = () => {
        if (this.connection === opening) this.connection = undefined
        reject(unavailable())
      }
      open.onerror = fail
      open.onblocked = fail
    })
    this.connection = opening
    return opening
  }

  private async transaction<T>(mode: IDBTransactionMode, operation: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const db = await this.open()
        return await new Promise<T>((resolve, reject) => {
          const tx = db.transaction('sessions', mode, { durability: 'strict' })
          tx.onabort = () => reject(unavailable())
          tx.onerror = () => reject(unavailable())
          const request = operation(tx.objectStore('sessions'))
          tx.oncomplete = () => resolve(request.result)
        })
      } catch (error) {
        this.connection = undefined
        if (attempt === 1 || (error instanceof AppAuthorizationError && error.code === AuthErrorCode.storageUnavailable)) {
          throw unavailable()
        }
      }
    }
    throw unavailable()
  }

  read(): Promise<SessionRecord | undefined> {
    return this.transaction('readonly', (store) => store.get(this.name))
  }
  write(record: SessionRecord): Promise<IDBValidKey> {
    return this.transaction('readwrite', (store) => store.put(record, this.name))
  }
  clear(): Promise<undefined> {
    return this.transaction('readwrite', (store) => store.delete(this.name))
  }
}
