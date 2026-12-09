import { describe, expect, it } from 'vitest'
import { nonNegotiableTitles, requiredPointers, testQualitySentences } from './support/agents-guard.js'
import { buildProofs, registrationName } from './support/guard-proofs.js'

const registered = new Set(buildProofs({ nonNegotiableTitles, testQualitySentences, requiredPointers }).map(proof => proof.test))

describe('mutation proofs', () => {
  for (const title of nonNegotiableTitles) {
    it(registrationName('title', title), () => {
      expect(registered.has(`counts the title ${JSON.stringify(title)} toward the pasted-text limit`)).toBe(true)
    })
  }

  for (const sentence of testQualitySentences) {
    it(registrationName('sentence', sentence), () => {
      expect(registered.has(`counts the sentence ${JSON.stringify(sentence)} toward the pasted-text limit`)).toBe(true)
    })
  }

  for (const pointer of requiredPointers) {
    it(registrationName('pointer', pointer), () => {
      expect(registered.has(`keeps ${JSON.stringify(pointer)}`)).toBe(true)
    })
  }
})
