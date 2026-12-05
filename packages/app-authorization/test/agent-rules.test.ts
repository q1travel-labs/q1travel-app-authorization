import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const packageDirectory = resolve(import.meta.dirname, '..')

describe('frozen API error fixture', () => {
  it('matches the reviewed upstream SHA-256', () => {
    const digest = createHash('sha256')
      .update(readFileSync(resolve(packageDirectory, 'fixtures/errors.json')))
      .digest('hex')
    expect(
      digest,
      'fixtures/errors.json is a read-only copy of the upstream API error catalogue. ' +
        'Copy upstream changes byte-for-byte, then update this hash only with reviewed API evidence in the PR.',
    ).toBe('b4a70956c9857a0d1fa576eb32d08c733d6788fd96d93a921d91cee8676d79e3')
  })
})

describe('src/core stays consumer-neutral', () => {
  const coreDirectory = resolve(packageDirectory, 'src/core')
  for (const file of readdirSync(coreDirectory)) {
    it(file, () => {
      const source = readFileSync(resolve(coreDirectory, file), 'utf8')
      const hint = 'consumer client IDs and extension installation IDs belong in app config, not src/core'
      expect(source, hint).not.toMatch(/q1travel-[a-z]/u)
      expect(source, hint).not.toMatch(/\b[a-p]{32}\b/u)
    })
  }
})
