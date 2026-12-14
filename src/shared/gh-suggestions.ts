import inventory from '../../tools/inventories/gh-axi.json' with { type: 'json' }

export function rewriteGhSuggestions(output: string, invocation?: { command: string, help: boolean }, truncated = false): string {
  if (!invocation || invocation.help || invocation.command === 'api' || truncated) return output
  if (invocation.command === 'pr view') output = output.replace(/^(  merge_state: [^\n]*?); gh-axi pr update-branch [^\n]*$/gm, '$1')
  if (invocation.command === 'release list') output = output.replace(/^(count: \d+ \(showing first \d+); run `gh-axi repo view` for total count\)$/gm, '$1)')
  return output.replace(/(^|\n)help\[(\d+)\]:\n((?:  [^\n]*\n)*  [^\n]*)(?=\n|$)/g, (block, prefix: string, count: string, body: string) => {
    const rows = body.trimEnd().split('\n')
    if (rows.length !== Number(count)) return block
    const help = rows.flatMap(row => {
      let ok = true
      const line = row.replace(/`(?:artium-axi )?gh-axi ([^`]+)`/g, (_, cmd: string) => {
        const route = inventory.commands.find(r => cmd === r.command || cmd.startsWith(r.command + ' '))
        const flags = [...cmd.matchAll(/(?:^|\s)(--[a-z][a-z-]*|-R)(?==|\s|$)/g)].map(m => m[1])
        if (!route || route.effect === 'write' || route.command === 'api' || /https?:\/\//.test(cmd) || flags.some(f => !Object.hasOwn(route.flags, f === '-R' ? 'repo' : f.slice(2))) || (route.repository && !flags.some(f => f === '-R' || f === '--repo'))) ok = false
        return `\`artium-axi gh-axi ${cmd}\``
      })
      return !ok || /\bgh-axi\b|\bgh auth\b|\bGH_[A-Z_]+\b/.test(line.replaceAll('artium-axi gh-axi', '')) ? [] : [line]
    })
    return help.length ? `${prefix}help[${help.length}]:\n${help.join('\n')}` : ''
  })
}
