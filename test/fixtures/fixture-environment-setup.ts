import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestProject } from 'vitest/node'
import { ensurePrebuiltTestCertificates } from '../fake-service/certificates.js'
import { clientInputPaths } from './client-inputs.js'
import { assertEgressIsolated } from './egress-isolation.js'

export default function setup(project: TestProject) {
  assertEgressIsolated()
  if (!project.isRootProject()) return
  process.env.ARTIUM_TEST_PREBUILT_CERTS = ensurePrebuiltTestCertificates(['localhost'])
  process.env.NODE_COMPILE_CACHE ??= join(tmpdir(), `artium-compile-cache-${process.getuid?.() ?? 0}`)
  project.provide('clientInputs', clientInputPaths())
}
