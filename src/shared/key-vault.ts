import { z } from 'zod'
import { instanceNameSchema } from './instance.js'

export const keyVaultCacheSeconds = 300
const optionalText = z.preprocess(v => typeof v === 'string' && !v.trim() ? undefined : v, z.string().optional()).optional()
export const keyVaultUrlSchema = z.string().regex(/^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/?$/i, 'url must be https://<vault>.vault.azure.net').transform(v => v.replace(/\/$/, '').toLowerCase())
export const keyVaultInputSchema = z.strictObject({
  url: keyVaultUrlSchema, tenantId: z.uuid('tenantId must be a UUID'), clientId: z.uuid('clientId must be a UUID'),
  auth: z.enum(['secret', 'certificate']), clientSecret: optionalText, certificatePem: optionalText, certificatePassword: optionalText,
  cacheSeconds: z.number().int().min(0).max(keyVaultCacheSeconds).default(keyVaultCacheSeconds), default: z.boolean().default(false),
})
export type KeyVaultInput = z.input<typeof keyVaultInputSchema>
export const keyVaultSchema = z.strictObject({
  name: instanceNameSchema, url: z.string(), tenantId: z.string(), clientId: z.string(), auth: z.enum(['secret', 'certificate']),
  cacheSeconds: z.number(), default: z.boolean(), revision: z.number().int().positive(),
})
export type KeyVault = z.infer<typeof keyVaultSchema>

const secretFields = ['token', 'clientSecret', 'privateKey', 'password', 'bindPassword', 'apiKey', 'accessKey', 'secretKey', 'accessToken', 'ticket', 'csrfPreventionToken', 'otp', 'passphrase'] as const
const authSecretFields = ['token', 'password', 'clientSecret', 'value'] as const
export const referenceableSecretFields: ReadonlySet<string> = new Set(secretFields)
export interface SecretReference { vault: string | undefined; name: string; version: string | undefined }
export const isSecretReference = (v: unknown): v is string => typeof v === 'string' && v.startsWith('keyvault:')
export function parseSecretReference(v: string): SecretReference | undefined {
  const m = /^keyvault:(?:([a-z0-9][a-z0-9-]{0,31})\/)?([0-9A-Za-z-]{1,127})(?:#([0-9a-fA-F]{32}))?$/.exec(v)
  return m ? { vault: m[1], name: m[2]!, version: m[3] } : undefined
}
export async function replaceSecretReferences(credential: unknown, replace: (value: string) => Promise<string>): Promise<unknown> {
  const visit = async (v: unknown, fields: readonly string[]): Promise<unknown> =>
    !v || typeof v !== 'object' || Array.isArray(v) ? v
      : Object.fromEntries(await Promise.all(Object.entries(v).map(async ([k, item]) => [k, fields.includes(k) && isSecretReference(item) ? await replace(item) : k === 'auth' ? await visit(item, authSecretFields) : item])))
  return visit(credential, secretFields)
}
