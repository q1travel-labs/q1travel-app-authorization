export interface CryptoPort {
  randomBytes(length: number): Uint8Array
  sha256(value: Uint8Array): Promise<Uint8Array>
}

export interface AuthorizationRequestConfig {
  readonly resource: string
  readonly authorizeUrl: string
  readonly clientId: string
  readonly redirectUri: string
  readonly scopes: readonly string[]
}

export interface PreparedAuthorizationRequest {
  readonly authorizationUrl: string
  readonly codeChallenge: string
  readonly codeVerifier: string
  readonly state: string
}

const BASE64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

export const encodeBase64Url = (value: Uint8Array): string => {
  let out = ''
  let i = 0
  const len = value.length
  for (; i + 2 < len; i += 3) {
    const n = (value[i] << 16) | (value[i + 1] << 8) | value[i + 2]
    out += BASE64URL[(n >>> 18) & 63] + BASE64URL[(n >>> 12) & 63] + BASE64URL[(n >>> 6) & 63] + BASE64URL[n & 63]
  }
  if (i < len) {
    const a = value[i]
    if (i + 1 === len) {
      out += BASE64URL[a >>> 2] + BASE64URL[(a & 3) << 4]
    } else {
      const b = value[i + 1]
      out += BASE64URL[a >>> 2] + BASE64URL[((a & 3) << 4) | (b >>> 4)] + BASE64URL[(b & 15) << 2]
    }
  }
  return out
}

const exactBytes = (value: Uint8Array): Uint8Array => {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new TypeError('Cryptographic operation failed.')
  }
  return value
}

export const createAuthorizationRequest = async (
  config: AuthorizationRequestConfig,
  crypto: CryptoPort,
): Promise<PreparedAuthorizationRequest> => {
  const state = encodeBase64Url(exactBytes(crypto.randomBytes(32)))
  const codeVerifier = encodeBase64Url(exactBytes(crypto.randomBytes(32)))
  const challenge = encodeBase64Url(
    exactBytes(await crypto.sha256(new TextEncoder().encode(codeVerifier))),
  )
  const url = new URL(config.authorizeUrl)
  url.searchParams.set('client_id', config.clientId)
  url.searchParams.set('redirect_uri', config.redirectUri)
  url.searchParams.set('response_type', 'code')
  url.searchParams.set('resource', config.resource)
  if (config.scopes.length) url.searchParams.set('scope', config.scopes.join(' '))
  url.searchParams.set('state', state)
  url.searchParams.set('code_challenge', challenge)
  url.searchParams.set('code_challenge_method', 'S256')
  return { authorizationUrl: url.toString(), codeChallenge: challenge, codeVerifier, state }
}
