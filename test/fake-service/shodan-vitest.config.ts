import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    fileParallelism: false,
    include: ['test/fake-service/shodan-sessions.cases.ts', 'test/fake-service/shodan-collections.cases.ts'],
    testTimeout: 120_000,
    hookTimeout: 30_000,
  },
})
