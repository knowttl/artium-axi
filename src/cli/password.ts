import { ArtiumError } from '../shared/errors.js'

export async function readPassword(stdin: boolean, envVar?: string): Promise<string> {
  if (stdin) {
    if (process.stdin.isTTY) throw new ArtiumError('INVALID_INPUT', 'Pipe the password to --password-stdin.')
    const chunks: Buffer[] = []; for await (const c of process.stdin) chunks.push(Buffer.from(c))
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '')
  }
  if (envVar && process.env[envVar] !== undefined) return process.env[envVar]!
  if (!process.stdin.isTTY || !process.stderr.isTTY) throw new ArtiumError('INVALID_INPUT', 'A password source is required.', 'Use --password-stdin or the documented password environment variable.')
  process.getBuiltinModule('node:readline').emitKeypressEvents(process.stdin)
  process.stdin.setRawMode(true); process.stdin.resume()
  try {
    return await new Promise<string>((res, rej) => {
      let pw = ''
      const onKey = (text: string, k: { name?: string, ctrl?: boolean }) => {
        if (k.name === 'return' || (k.ctrl && k.name === 'c')) { process.stdin.off('keypress', onKey); k.ctrl ? rej(new ArtiumError('CANCELLED')) : res(pw) }
        else if (k.name === 'backspace') pw = Array.from(pw).slice(0, -1).join('')
        else if (text && !k.ctrl && !/\p{Cc}/u.test(text)) pw += text
      }
      process.stdin.on('keypress', onKey)
      process.stderr.write(envVar === 'ARTIUM_AXI_CURRENT_PASSWORD' ? 'Current password: ' : 'Password: ')
    })
  } finally { process.stdin.setRawMode(false); process.stdin.pause(); process.stderr.write('\n') }
}
