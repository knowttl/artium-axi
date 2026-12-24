import { z } from 'zod'
import { instanceNameSchema } from './instance.js'
import { toolSchema } from './cli-api.js'

export const intakeCodeSchema = z.string().regex(/^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/)
export const intakeReturnSchema = z.string().regex(/^\/admin\/secret-intake\?code=[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/)
export const intakeStatusSchema = z.enum(['pending', 'completed', 'failed', 'cancelled', 'expired'])

const id = z.string().min(1).max(128), revision = z.number().int().min(0), nonSecretFields = z.record(z.string(), z.unknown())
const instanceTarget = <K extends z.ZodType>(kind: K) => z.strictObject({ kind, tool: toolSchema, name: instanceNameSchema })

export const intakeCreateSchema = z.union([
  z.strictObject({ target: instanceTarget(z.literal('tool-instance-create')), nonSecretFields, description: z.string().max(500).optional(), expectedToolRevision: revision }),
  z.strictObject({ target: instanceTarget(z.enum(['tool-instance-save', 'tool-instance-replace'])), nonSecretFields, expectedId: id, expectedRevision: revision, expectedToolRevision: revision }),
  z.strictObject({ target: z.strictObject({ kind: z.literal('sso-provider-credential'), provider: id }), nonSecretFields, expectedRevision: revision, expectedProviderRevision: revision }),
  z.strictObject({ target: z.strictObject({ kind: z.literal('ssh-credential'), id: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/) }), nonSecretFields, expectedRevision: revision }),
  z.strictObject({ target: z.strictObject({ kind: z.literal('user-create') }), nonSecretFields: z.strictObject({ username: z.string().min(1), displayName: z.string().min(1), administrator: z.boolean(), roleIds: z.array(id).max(1) }) }),
  z.strictObject({ target: z.strictObject({ kind: z.literal('user-reset'), userId: id }), nonSecretFields: z.strictObject({}) }),
])
export type IntakeCreate = z.infer<typeof intakeCreateSchema>

export const intakeTokenSchema = z.strictObject({ intakeToken: z.string().min(1).max(128) })
export const intakeStartResponseSchema = z.strictObject({ intakeToken: z.string(), userCode: intakeCodeSchema, verificationUri: z.string(), expiresAt: z.number().int(), intervalMs: z.number().int().positive() })
export const intakePollResponseSchema = z.strictObject({ status: intakeStatusSchema, result: z.record(z.string(), z.unknown()).optional(), errorCode: z.string().optional() })
