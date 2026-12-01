import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestProject } from 'vitest/node'
import { createTestCertificates } from '../fake-service/certificates.js'

export default function setup(project: TestProject) {
  if (!project.isRootProject()) return
  const directory = mkdtempSync(join(tmpdir(), 'artium-prebuilt-certs-'))
  try {
    createTestCertificates(directory, ['localhost'])
  } catch (error) {
    rmSync(directory, { recursive: true, force: true })
    throw error
  }
  process.env.ARTIUM_TEST_PREBUILT_CERTS = directory
  process.env.NODE_COMPILE_CACHE ??= join(tmpdir(), `artium-compile-cache-${process.getuid?.() ?? 0}`)
  return () => rmSync(directory, { recursive: true, force: true })
}
