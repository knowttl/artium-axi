import { z } from 'zod'
import { instanceNameSchema } from './instance.js'

export const keyVaultCacheSeconds = 300

const optionalText = z.preprocess(value => typeof value === 'string' && !value.trim() ? undefined : value, z.string().optional()).optional()
export const keyVaultUrlSchema = z.string().regex(/^https:\/\/[a-z0-9-]{3,24}\.vault\.azure\.net\/?$/i,
  'url must be https://<vault>.vault.azure.net').transform(value => value.replace(/\/$/, '').toLowerCase())

export const keyVaultInputSchema = z.strictObject({
  url: keyVaultUrlSchema,
  tenantId: z.uuid('tenantId must be a UUID'),
  clientId: z.uuid('clientId must be a UUID'),
  auth: z.enum(['secret', 'certificate']),
  clientSecret: optionalText,
  certificatePem: optionalText,
  certificatePassword: optionalText,
  cacheSeconds: z.number().int().min(0).max(keyVaultCacheSeconds).default(keyVaultCacheSeconds),
  default: z.boolean().default(false),
})
export type KeyVaultInput = z.input<typeof keyVaultInputSchema>

export const keyVaultSchema = z.strictObject({
  name: instanceNameSchema, url: z.string(), tenantId: z.string(), clientId: z.string(), auth: z.enum(['secret', 'certificate']),
  cacheSeconds: z.number(), default: z.boolean(), revision: z.number().int().positive(),
})
export type KeyVault = z.infer<typeof keyVaultSchema>

const secretFields = ['token', 'clientSecret', 'privateKey', 'password', 'bindPassword', 'apiKey', 'accessKey', 'secretKey',
  'accessToken', 'ticket', 'csrfPreventionToken', 'otp', 'passphrase'] as const
const authSecretFields = ['token', 'password', 'clientSecret', 'value'] as const
export const referenceableSecretFields: ReadonlySet<string> = new Set(secretFields)

export interface SecretReference { vault: string | undefined, name: string, version: string | undefined }

export const isSecretReference = (value: unknown): value is string => typeof value === 'string' && value.startsWith('keyvault:')

export function parseSecretReference(value: string): SecretReference | undefined {
  const match = /^keyvault:(?:([a-z0-9][a-z0-9-]{0,31})\/)?([0-9A-Za-z-]{1,127})(?:#([0-9a-fA-F]{32}))?$/.exec(value)
  return match ? { vault: match[1], name: match[2]!, version: match[3] } : undefined
}

export async function replaceSecretReferences(credential: unknown, replace: (value: string) => Promise<string>): Promise<unknown> {
  async function visit(value: unknown, fields: readonly string[]): Promise<unknown> {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return value
    return Object.fromEntries(await Promise.all(Object.entries(value).map(async ([key, item]) => {
      if (fields.includes(key) && isSecretReference(item)) return [key, await replace(item)]
      return [key, key === 'auth' ? await visit(item, authSecretFields) : item]
    })))
  }
  return visit(credential, secretFields)
}
