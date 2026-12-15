import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

const image = readFileSync('Dockerfile', 'utf8').match(/^FROM (\S+) AS builder$/m)?.[1]
if (!image?.includes('@sha256:')) throw new Error('Expected a pinned Node base image in Dockerfile')

const inspect = spawnSync('docker', ['image', 'inspect', image], { stdio: 'ignore' })
if (inspect.status !== 0) {
  console.error(inspect.error
    ? `Cannot run docker to check the pinned Node image: ${inspect.error.message}`
    : `Pinned Node image is not available locally and the smoke run uses --pull=never. Run: docker pull ${image}`)
  process.exit(1)
}

const inputs = ['dist', 'node_modules', 'package.json', 'tools', 'test/container-smoke.mjs']
const result = spawnSync('docker', ['run', '--rm', '--init', '--pull=never', '--network=none',
  '--read-only', '--cpus=2', '--memory=512m', '--tmpfs', '/tmp', '--workdir', '/work',
  ...inputs.flatMap(path => ['--mount', `type=bind,src=${process.cwd()}/${path},dst=/work/${path},readonly`]), image,
  'node', '--test', 'test/container-smoke.mjs'], { stdio: 'inherit' })
if (result.error) throw result.error
process.exitCode = result.status ?? 1
