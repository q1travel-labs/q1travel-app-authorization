import { AppAuthorizationError, AuthErrorCode } from './types.js'

const STATE_PATTERN = /^[\x20-\x7e]{1,512}$/u

const exactKeys = (url: URL, required: readonly string[], optional: readonly string[] = []): boolean => {
  const keys = [...url.searchParams.keys()]
  return new Set(keys).size === keys.length && required.every((key) => url.searchParams.has(key)) &&
    keys.every((key) => required.includes(key) || optional.includes(key))
}

export const validateAuthorizationCallback = (
  callbackUrl: string,
  redirectUri: string,
  expectedState: string,
  issuer: string,
): string => {
  let callback: URL
  try {
    callback = new URL(callbackUrl)
  } catch {
    throw new AppAuthorizationError(AuthErrorCode.invalidCallback)
  }
  if (
    callbackUrl.split('?')[0] !== redirectUri || callbackUrl.includes('#') ||
    callback.origin + callback.pathname !== redirectUri
  ) {
    throw new AppAuthorizationError(AuthErrorCode.invalidCallback)
  }
  const state = callback.searchParams.get('state')
  if (state === null || !STATE_PATTERN.test(state) || state !== expectedState) {
    throw new AppAuthorizationError(AuthErrorCode.stateMismatch)
  }
  if (callback.searchParams.get('iss') !== issuer) throw new AppAuthorizationError(AuthErrorCode.invalidCallback)
  if (exactKeys(callback, ['error', 'state', 'iss'], ['error_description', 'error_uri'])) {
    throw new AppAuthorizationError(
      callback.searchParams.get('error') === 'access_denied'
        ? AuthErrorCode.authorizationDenied
        : AuthErrorCode.oauthInvalidRequest,
    )
  }
  if (!exactKeys(callback, ['code', 'state', 'iss'])) {
    throw new AppAuthorizationError(AuthErrorCode.invalidCallback)
  }
  const code = callback.searchParams.get('code')
  if (code === null || !/^[\x20-\x7e]+$/u.test(code)) {
    throw new AppAuthorizationError(AuthErrorCode.invalidCallback)
  }
  return code
}
