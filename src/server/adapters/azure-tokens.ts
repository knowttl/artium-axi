import { ClientAssertion, ConfidentialClientApplication, CryptoProvider } from '@azure/msal-node'
import type { INetworkModule, NodeAuthOptions } from '@azure/msal-node'
import { z } from 'zod'
import { isRuntimeTlsCode } from '../../shared/diagnostic.js'
import { ArtiumError } from '../../shared/errors.js'
import { azureAdvice, certificateErrorCodePattern, diagnosticError, retestFields, safeDiagnostic } from '../health/diagnostic.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { certificatePinMismatchMessage, credentialFetch } from '../credential-tls.js'

const nonempty = z.string().min(1).refine(value => value.trim().length > 0)
const identity = { tenantId: z.uuid(), clientId: z.uuid() }
export const azureCredentialSchema = z.discriminatedUnion('auth', [
  z.object({ ...identity, auth: z.literal('secret'), clientSecret: nonempty }).strict(),
  z.object({ ...identity, auth: z.literal('certificate'), privateKey: nonempty,
    thumbprintSha256: z.string().regex(/^[a-fA-F0-9]{64}$/) }).strict(),
])
export type AzureCredential = z.infer<typeof azureCredentialSchema>

// Pinned az-axi dist/lib/auth.js RESOURCE_URL; the pin is owned by tools/package.json.
// Live scope acceptance: https://github.com/knowttl/artium-axi/blob/archive/internal-docs/docs/evidence-ledger.md.
export const azureAudiences = Object.freeze({
  arm: 'https://management.azure.com/',
  logs: 'https://api.loganalytics.io',
  graph: 'https://graph.microsoft.com',
  storage: 'https://storage.azure.com/',
  vault: 'https://vault.azure.net/',
  registry: 'https://containerregistry.azure.net',
  devops: '499b84ac-1321-427f-aa17-267ca6975798',
})
export type AzureResource = keyof typeof azureAudiences

export interface AzureToken {
  accessToken: string
  expiresAt: number
  secrets: string[]
}

// One acquisition, with no persistent cache.
export async function mintAzureToken(value: unknown, resource: AzureResource, networkClient?: INetworkModule, signal?: AbortSignal,
  trust: readonly CredentialTrust[] = []): Promise<AzureToken> {
  let transportFailure: unknown
  let upstreamStatus: number | undefined
  const secrets: string[] = []
  try {
    const parsed = azureCredentialSchema.safeParse(value)
    if (!parsed.success || !Object.hasOwn(azureAudiences, resource)) throw new ArtiumError('CREDENTIAL_INVALID')
    const credential = parsed.data
    secrets.push(credential.auth === 'secret' ? credential.clientSecret : credential.privateKey)
    const auth: NodeAuthOptions = {
      clientId: credential.clientId,
      authority: `https://login.microsoftonline.com/${credential.tenantId}`,
    }
    if (credential.auth === 'secret') auth.clientSecret = credential.clientSecret
    else {
      const assertion = ClientAssertion.fromCertificateWithSha256Thumbprint(credential.thumbprintSha256, credential.privateKey)
      // MSAL signs the assertion. Retain the exact submitted value for the runner's output scan.
      auth.clientAssertion = async ({ clientId, tokenEndpoint }) => {
        const jwt = assertion.getJwt(new CryptoProvider(), clientId, tokenEndpoint!)
        secrets.push(jwt)
        return jwt
      }
    }
    if (!networkClient) {
      const request = async <T>(url: string, method: string, options?: import('@azure/msal-node').NetworkRequestOptions) => {
        const init = { method, headers: options?.headers, body: options?.body, signal }
        const response = trust.length ? await credentialFetch(url, init, trust) : await fetch(url, init)
        let body: T
        try { body = await response.json() as T } catch (error) {
          if (!(error instanceof SyntaxError)) throw error
          throw Object.assign(new Error('Invalid identity provider response'), { status: response.status })
        }
        if (!response.ok && ![400, 401, 403].includes(response.status)) {
          const errorCode = (body as { error?: unknown } | null)?.error
          throw Object.assign(new Error('Identity provider HTTP failure'), {
            status: response.status, ...(typeof errorCode === 'string' ? { errorCode } : {}),
          })
        }
        return { status: response.status, headers: Object.fromEntries(response.headers), body }
      }
      networkClient = {
        sendGetRequestAsync: (url, options) => request(url, 'GET', options),
        sendPostRequestAsync: (url, options) => request(url, 'POST', options),
      }
    }
    if (networkClient) {
      const transport = networkClient
      const guarded = async <T>(request: () => Promise<T>): Promise<T> => {
        try {
          const response = await request()
          const status = (response as { status?: number }).status
          if (typeof status === 'number' && status >= 400) upstreamStatus = status
          return response
        } catch (error) { transportFailure = error; throw error }
      }
      networkClient = {
        sendGetRequestAsync: (url, options) => guarded(() => transport.sendGetRequestAsync(url, options)),
        sendPostRequestAsync: (url, options) => guarded(() => transport.sendPostRequestAsync(url, options)),
      }
    }
    const client = new ConfidentialClientApplication({
      auth,
      system: { ...(networkClient ? { networkClient } : {}),
        loggerOptions: { piiLoggingEnabled: false, loggerCallback: () => {} } },
    })
    const result = await client.acquireTokenByClientCredential({ scopes: [`${azureAudiences[resource]}/.default`] })
    if (!result?.accessToken || !result.expiresOn) throw diagnosticError('UPSTREAM_AUTH_FAILED', {
      stage: 'token acquisition', host: 'login.microsoftonline.com', message: 'The identity provider returned no usable access token.' })
    return { accessToken: result.accessToken, expiresAt: result.expiresOn.getTime(), secrets: [...secrets, result.accessToken] }
  } catch (error) {
    if (error instanceof ArtiumError) throw error
    const failure = azureTokenFailure(transportFailure ?? error, transportFailure !== undefined, upstreamStatus)
    failure.diagnostic = safeDiagnostic(failure.diagnostic, secrets)
    throw failure
  }
}

function azureTokenFailure(error: unknown, transport: boolean, status?: number): ArtiumError {
  const fields = error as { errorCode?: string, errorMessage?: string, message?: string, code?: string, status?: number, cause?: { code?: string } }
  // Inspect only to select an allowlisted explanation. Never forward the response body.
  const text = [fields?.errorCode, fields?.errorMessage, fields?.message, fields?.code, fields?.cause?.code].join(' ')
  const providerCode = /\bAADSTS\d{4,8}\b/.exec(text)?.[0]
  const host = 'login.microsoftonline.com'
  const toolCode = providerCode ?? (['invalid_client', 'temporarily_unavailable', 'server_error', 'slow_down'].includes(fields?.errorCode ?? '') ? fields.errorCode : undefined)
  const structured = retestFields({ providerCode, upstreamStatus: fields?.status ?? status })
  if ((fields?.status ?? status) !== undefined && ![400, 401, 403].includes((fields?.status ?? status)!)
    || ['temporarily_unavailable', 'server_error'].includes(fields?.errorCode ?? '')) return diagnosticError('TOOL_FAILED', {
    stage: 'token acquisition', host, message: 'The identity provider service could not complete token acquisition.',
    ...(toolCode ? { toolCode } : {}), ...structured, hint: 'Try again later and check identity provider service availability.' })
  const verificationCode = certificateErrorCodePattern.exec(text)?.[0]
  const runtimeCode = transport ? fields?.cause?.code ?? fields?.code : undefined
  if (verificationCode === 'CERTIFICATE_PIN_MISMATCH') return diagnosticError('UPSTREAM_TLS_FAILED', {
    stage: 'TLS', host, message: certificatePinMismatchMessage, toolCode: verificationCode, ...structured })
  if (verificationCode || /certificate verification|ERR_TLS/i.test(text)) return diagnosticError('UPSTREAM_TLS_FAILED', {
    stage: 'TLS', host, message: `TLS certificate verification failed contacting ${host}.`,
    ...(verificationCode ? { toolCode: verificationCode } : retestFields({ toolCode: isRuntimeTlsCode(runtimeCode) ? runtimeCode : undefined }, 'runtime')),
    ...structured, hint: 'Check the certificate chain and upstream trusted-CA configuration.' })
  if (transport && fields?.status === undefined || /network|ENOTFOUND|ECONN|ETIMEDOUT|EAI_AGAIN|timeout|aborted/i.test(text)) return diagnosticError('UPSTREAM_NETWORK_FAILED', {
    stage: /ENOTFOUND|EAI_AGAIN|DNS/i.test(text) ? 'DNS' : 'token acquisition', host,
    message: `Token acquisition could not reach ${host}.`, ...structured,
    ...retestFields({ toolCode: runtimeCode }, 'runtime'), hint: 'Check DNS, routing, firewall rules and timeouts.' })
  if (/key|PEM|DECODER|crypto/i.test(text) && !providerCode) return diagnosticError('CREDENTIAL_INVALID', {
    stage: 'configuration', message: 'Invalid credential field: privateKey.' })
  return diagnosticError('UPSTREAM_AUTH_FAILED', { stage: 'token acquisition', host,
    message: 'The identity provider rejected token acquisition.', ...(toolCode ? { toolCode } : {}), ...structured,
    hint: providerCode && azureAdvice[providerCode] || 'Check the tenant, application credential and permissions.' })
}
