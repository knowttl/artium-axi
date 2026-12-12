import { decode, encode } from '@toon-format/toon'
import { expect, test, vi } from 'vitest'
import { rewriteSuggestions } from './rewrite.js'
import { main as unifiMain } from '../../tools/node_modules/@knowttl/unifi-axi/dist/cli.js'
import { main as proxmoxMain } from '../../tools/node_modules/@knowttl/proxmox-axi/dist/cli.js'

async function runUpstream(tool: 'unifi-axi' | 'proxmox-axi', args: string[]): Promise<string> {
  let out = ''
  const writeSpy = vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    out += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8')
    return true
  })
  const logSpy = vi.spyOn(console, 'log').mockImplementation((...parts: unknown[]) => {
    out += parts.map(String).join(' ') + '\n'
  })
  const prevExit = process.exitCode
  try {
    if (tool === 'unifi-axi') await unifiMain(args)
    else await proxmoxMain(args)
  } finally {
    writeSpy.mockRestore()
    logSpy.mockRestore()
    process.exitCode = prevExit
  }
  return out
}

test.each([
  { tool: 'unifi-axi' as const, args: ['info', '--help'], command: 'info', flags: ['full', 'help'] },
  { tool: 'unifi-axi' as const, args: ['--help'], command: '', flags: ['full', 'help', 'site'] },
  { tool: 'unifi-axi' as const, args: ['commands'], command: '', flags: ['full', 'help', 'site'] },
  { tool: 'unifi-axi' as const, args: ['network', '--help'], command: 'network', flags: ['help'] },
  { tool: 'unifi-axi' as const, args: ['network', 'create', '--help'], command: 'network create',
    flags: ['body-file', 'confirm', 'execute', 'help', 'request-id', 'site'] },
  { tool: 'proxmox-axi' as const, args: ['get', '/version', '--help'], command: 'get /version',
    flags: ['catalogue', 'fields', 'format', 'full', 'help', 'limit'] },
  { tool: 'proxmox-axi' as const, args: ['get', '/version', '--help', '--format', 'json'], command: 'get /version',
    flags: ['catalogue', 'fields', 'format', 'full', 'help', 'limit'] },
])('$tool normalizes published help $args against admitted commands', async ({ tool, args, command, flags }) => {
  const native = await runUpstream(tool, args)
  const output = rewriteSuggestions(native, tool)
  const document = (output.trimStart().startsWith('{') ? JSON.parse(output) : decode(output)) as {
    command: string, usage: string, flags: Record<string, string>, examples: string[], commands?: string[], help: string[] }
  const hosted = `artium-axi ${tool}${command ? ` ${command}` : ''}`
  expect(document.command).toBe(hosted)
  expect(document.usage).toBe(`${hosted} [flags]`)
  expect(Object.keys(document.flags).sort()).toEqual(flags)
  expect(document.examples).toEqual([`${hosted} --help`])
  expect(document.commands ?? []).not.toContain('profile configure')
  if (tool === 'proxmox-axi') expect(document.commands ?? []).not.toContain('acl-rule create')
  expect(document.commands ?? []).not.toContain('home')
  expect(document.help).not.toContain('Ask an administrator to update the managed credential.')
  expect(rewriteSuggestions(output, tool)).toBe(output)
})

test.each(['status', 'log', 'wait'])('Proxmox task %s help includes owned journal recovery', async action => {
  const native = await runUpstream('proxmox-axi', ['task', action, '--help'])
  const document = decode(rewriteSuggestions(native, 'proxmox-axi')) as { command: string, flags: Record<string, string> }
  expect(document.command).toBe(`artium-axi proxmox-axi task ${action}`)
  expect(document.flags).toHaveProperty('journal', 'value')
  expect(document.flags).toHaveProperty('api-upid', 'value')
})

test.each([
  { tool: 'unifi-axi', help: ['unifi-axi device list --site synthetic-site --config /synthetic/config --profile artium',
    'unifi-axi site list --profile artium'], expected: ['artium-axi unifi-axi device list --site synthetic-site', 'artium-axi unifi-axi site list'] },
  { tool: 'proxmox-axi', help: ['proxmox-axi task status --api-node <node> --api-upid <UPID>'],
    expected: ['artium-axi proxmox-axi task status --api-node <node> --api-upid <UPID>'] },
])('$tool retains operational continuations in both formats', ({ tool, help, expected }) => {
  for (const serialize of [encode, JSON.stringify]) {
    const input = { status: 'running', help, data: { help: ['Keep resource data'] } }
    const output = rewriteSuggestions(serialize(input), tool)
    const document = (output.trimStart().startsWith('{') ? JSON.parse(output) : decode(output)) as typeof input
    expect(document).toEqual({ ...input, help: expected })
    expect(rewriteSuggestions(output, tool)).toBe(output)
  }
})

test.each(['unifi-axi', 'proxmox-axi'])('%s authentication recovery uses managed credentials in both formats', tool => {
  for (const serialize of [encode, JSON.stringify]) {
    const input = { error: { code: 'AUTH_REQUIRED', message: 'No available credential.' },
      help: [`${tool} auth status --config /synthetic/config`, `${tool} profile configure --file /synthetic/profile`] }
    const output = rewriteSuggestions(serialize(input), tool)
    const document = (output.trimStart().startsWith('{') ? JSON.parse(output) : decode(output)) as typeof input
    expect(document.error).toEqual(input.error)
    expect(document.help).toContain('Ask an administrator to update the managed credential.')
    expect(document.help.join('\n')).not.toMatch(/--config|profile configure|auth status/)
    expect(rewriteSuggestions(output, tool)).toBe(output)
  }
})
