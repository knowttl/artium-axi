import { toolsResponseSchema } from '../shared/cli-api.js'
import { ArtiumError } from '../shared/errors.js'
import { Client } from './http.js'
import { instanceAdvice } from './views.js'

export async function sessionContext(): Promise<string> {
  let client: Client | undefined, deadline: NodeJS.Timeout | undefined
  const cancel = () => client?.cancel()
  try {
    client = new Client(process.env, undefined, 5_000); deadline = setTimeout(cancel, 5_000)
    process.once('SIGTERM', cancel); process.once('SIGINT', cancel)
    const p = toolsResponseSchema.safeParse(await client.authenticated('/v1/tools', 'GET', undefined, client.sessions.read()))
    if (!p.success) throw new ArtiumError('INVALID_RESPONSE')
    const tools = [...new Map(p.data.tools.map(t => [t.name, t])).values()], adv = instanceAdvice(tools)
    return `artium: available\ntools[${tools.length}]{name,status,readOnly,instances}:\n${tools.map(t => `  ${t.name},${t.status},${t.readOnly ?? true},${t.instances.length}`).join('\n')}\nnext: artium-axi tools\nnote: ${adv ? JSON.stringify(`Server roles and write gates still apply. ${adv}`) : 'Server roles and write gates still apply.'}\n`
  } catch (e) {
    return `artium: unavailable\nreason: ${e instanceof ArtiumError ? e.code : 'INTERNAL_ERROR'}\nnote: Current tool access could not be verified; no cached grants are shown.\nnext: artium-axi doctor\n`
  } finally { clearTimeout(deadline); process.off('SIGTERM', cancel); process.off('SIGINT', cancel) }
}
