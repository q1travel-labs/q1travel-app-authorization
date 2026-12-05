// The only runtime globals src/core may use: available in every JS runtime the SDK targets.
// Anything else (chrome, fetch, crypto, storage, navigator) must reach core through a port.
declare class URL {
  constructor(url: string, base?: string | URL)
  hash: string
  host: string
  hostname: string
  href: string
  origin: string
  password: string
  pathname: string
  port: string
  protocol: string
  search: string
  readonly searchParams: URLSearchParams
  username: string
  toString(): string
}
declare class URLSearchParams {
  constructor(init?: string | Record<string, string> | [string, string][])
  append(name: string, value: string): void
  get(name: string): string | null
  getAll(name: string): string[]
  has(name: string): boolean
  keys(): IterableIterator<string>
  set(name: string, value: string): void
  toString(): string
  readonly size: number
}
declare class TextEncoder {
  encode(input?: string): Uint8Array
}
declare function btoa(data: string): string
