import type { FastifyRequest } from 'fastify'
import type { BrowserShell } from '../shell.js'
import { z } from 'zod'
import { ArtiumError } from '../../shared/errors.js'
import { themeModes } from '../../views/theme-switch.js'

const themeModeSchema = z.enum(themeModes)
export const themeCookie = 'artium-theme'
const cookieOpts = { path: '/', secure: true, httpOnly: true, sameSite: 'lax', maxAge: 365 * 24 * 60 * 60 } as const
export const readThemeMode = (req: FastifyRequest) => themeModeSchema.catch('system').parse(req.cookies?.[themeCookie])
export function registerThemeRoute(shell: BrowserShell): void {
  shell.app.post('/theme', async (req, reply) => {
    const input = z.object({ theme: themeModeSchema, next: z.string().regex(/^\/(?![/\\])[^\u0000-\u001f\u007f]*$/).catch('/') }).safeParse(req.body)
    if (!input.success) throw new ArtiumError('INVALID_INPUT')
    return reply.setCookie(themeCookie, input.data.theme, cookieOpts).redirect(input.data.next, 303)
  })
}
