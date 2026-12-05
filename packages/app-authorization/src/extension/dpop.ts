import { encodeBase64Url } from '../core/pkce.js'
import { AppAuthorizationError, AuthErrorCode } from '../core/types.js'

export const createProofKey = (): Promise<CryptoKeyPair> =>
  crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])

const utf8 = new TextEncoder()
const encode = (object: object) => encodeBase64Url(utf8.encode(JSON.stringify(object)))
const jwkHeaderCache = new WeakMap<CryptoKey, Promise<string>>()

function encodedHeader(publicKey: CryptoKey): Promise<string> {
  const cached = jwkHeaderCache.get(publicKey)
  if (cached) return cached
  const pending = crypto.subtle.exportKey('jwk', publicKey).then(
    ({ kty, crv, x, y }) => encode({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } }),
    (error) => { jwkHeaderCache.delete(publicKey); throw error },
  )
  jwkHeaderCache.set(publicKey, pending)
  return pending
}

function proofHtu(url: string): string {
  if (!url.includes('@')) {
    const cut = url.search(/[?#]/u)
    return cut === -1 ? url : url.slice(0, cut)
  }
  const target = new URL(url)
  return target.origin + target.pathname
}

async function proof(
  key: CryptoKeyPair,
  url: string,
  method: string,
  time: number,
  nonce: string | undefined,
  ath: string | undefined,
) {
  const header = await encodedHeader(key.publicKey)
  const claims = encode({
    htm: method, htu: proofHtu(url), iat: Math.floor(time / 1000),
    jti: crypto.randomUUID(), nonce, ath,
  })
  const input = header + '.' + claims
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, utf8.encode(input))
  return input + '.' + encodeBase64Url(new Uint8Array(signature))
}

function hasNonceChallenge(header: string): boolean {
  // A comma outside a quoted string can introduce either a scheme or its next parameter.
  const members = /((?:[^",]|"(?:[^"\\]|\\.)*")*)(?:,|$)/gyu
  const authParam = /^[^\s=]+[ \t]*=[ \t]*(?:"(?:[^"\\]|\\.)*"|[^\s"=]+)$/u
  let dpop = false
  while (members.lastIndex < header.length) {
    const entry = members.exec(header)
    if (!entry) return false
    let parameter = entry[1].trim()
    const scheme = /^([^\s=]+)(?:[ \t]+([^= \t].*))?$/u.exec(parameter)
    if (scheme) {
      dpop = scheme[1].toLowerCase() === 'dpop' && scheme[2] !== undefined && authParam.test(scheme[2])
      parameter = scheme[2] ?? ''
    }
    const error = /^error[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|([^\s"]+))$/iu.exec(parameter)
    const value = error?.[1] !== undefined ? error[1].replace(/\\(.)/gu, '$1') : error?.[2]
    if (dpop && value === 'use_dpop_nonce') return true
  }
  return false
}

async function challenged(response: Response, server: 'as' | 'rs'): Promise<boolean> {
  if (server === 'as') {
    if (response.status !== 400) return false
    const body = await response.clone().json().catch(() => null)
    return body?.error === 'use_dpop_nonce'
  }
  return response.status === 401 && hasNonceChallenge(response.headers.get('WWW-Authenticate') ?? '')
}

export function createSignedFetch(fetch: typeof globalThis.fetch, now: () => number) {
  const nonces: Partial<Record<'as' | 'rs', string>> = {}
  let athCache: { token: string; hash: string } | undefined

  const accessTokenHash = async (token: string | undefined): Promise<string | undefined> => {
    if (!token) return undefined
    if (athCache?.token === token) return athCache.hash
    const hash = encodeBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(token))))
    athCache = { token, hash }
    return hash
  }

  const signed = async (server: 'as' | 'rs', key: CryptoKeyPair, request: Request, accessToken?: string): Promise<Response> => {
    let proofNonce = nonces[server]
    const ath = await accessTokenHash(accessToken)
    for (let attempt = 0; ; attempt++) {
      const headers = new Headers(request.headers)
      headers.set('DPoP', await proof(key, request.url, request.method, now(), proofNonce, ath))
      if (accessToken) headers.set('Authorization', 'DPoP ' + accessToken)
      let response: Response
      try {
        const target = request.body === null ? request : request.clone()
        response = await fetch(target, { headers, credentials: 'omit', redirect: 'error', cache: 'no-store' })
      } catch {
        throw new AppAuthorizationError(AuthErrorCode.networkUnavailable)
      }
      const nonce = response.headers.get('DPoP-Nonce')
      if (nonce) nonces[server] = nonce
      if (!await challenged(response, server)) return response
      void response.body?.cancel().catch(() => undefined)
      if (!nonce || attempt > 0) throw new AppAuthorizationError(AuthErrorCode.nonceChallenge)
      proofNonce = nonce
    }
  }
  signed.clearTokenCache = () => { athCache = undefined }
  return signed
}

export type SignedFetch = ReturnType<typeof createSignedFetch>
