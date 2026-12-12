import { ClientAssertion, ConfidentialClientApplication, CryptoProvider, type INetworkModule, type NodeAuthOptions } from '@azure/msal-node'
import { z } from 'zod'
import { isRuntimeTlsCode } from '../../shared/diagnostic.js'
import { ArtiumError } from '../../shared/errors.js'
import { azureAdvice, certificateErrorCodePattern, diagnosticError, retestFields, safeDiagnostic } from '../health/diagnostic.js'
import type { CredentialTrust } from '../store/trusted-certificates.js'
import { certificatePinMismatchMessage, credentialFetch } from '../credential-tls.js'

const nonempty = z.string().min(1).refine(v => v.trim().length > 0), identity = { tenantId: z.uuid(), clientId: z.uuid() }
export const azureCredentialSchema = z.discriminatedUnion('auth', [z.object({ ...identity, auth: z.literal('secret'), clientSecret: nonempty }).strict(), z.object({ ...identity, auth: z.literal('certificate'), privateKey: nonempty, thumbprintSha256: z.string().regex(/^[a-fA-F0-9]{64}$/) }).strict()])
export type AzureCredential = z.infer<typeof azureCredentialSchema>
export const azureAudiences = Object.freeze({ arm: 'https://management.azure.com/', logs: 'https://api.loganalytics.io', graph: 'https://graph.microsoft.com', storage: 'https://storage.azure.com/', vault: 'https://vault.azure.net/', registry: 'https://containerregistry.azure.net', devops: '499b84ac-1321-427f-aa17-267ca6975798' })
export type AzureResource = keyof typeof azureAudiences
export interface AzureToken { accessToken: string; expiresAt: number; secrets: string[] }

export async function mintAzureToken(value: unknown, resource: AzureResource, networkClient?: INetworkModule, signal?: AbortSignal, trust: readonly CredentialTrust[] = []): Promise<AzureToken> {
  let transportFailure: unknown, upstreamStatus: number | undefined; const secrets: string[] = []
  try {
    const parsed = azureCredentialSchema.safeParse(value); if (!parsed.success || !Object.hasOwn(azureAudiences, resource)) throw new ArtiumError('CREDENTIAL_INVALID')
    const cred = parsed.data; secrets.push(cred.auth === 'secret' ? cred.clientSecret : cred.privateKey)
    const auth: NodeAuthOptions = { clientId: cred.clientId, authority: `https://login.microsoftonline.com/${cred.tenantId}` }
    if (cred.auth === 'secret') auth.clientSecret = cred.clientSecret
    else { const assertion = ClientAssertion.fromCertificateWithSha256Thumbprint(cred.thumbprintSha256, cred.privateKey); auth.clientAssertion = async ({ clientId, tokenEndpoint }) => { const jwt = assertion.getJwt(new CryptoProvider(), clientId, tokenEndpoint!); secrets.push(jwt); return jwt } }
    if (!networkClient) {
      const req = async <T>(url: string, method: string, options?: import('@azure/msal-node').NetworkRequestOptions) => {
        const init = { method, headers: options?.headers, body: options?.body, signal }, res = trust.length ? await credentialFetch(url, init, trust) : await fetch(url, init)
        let body: T; try { body = await res.json() as T } catch (e) { if (!(e instanceof SyntaxError)) throw e; throw Object.assign(new Error('Invalid identity provider response'), { status: res.status }) }
        if (!res.ok && ![400, 401, 403].includes(res.status)) { const ec = (body as { error?: unknown } | null)?.error; throw Object.assign(new Error('Identity provider HTTP failure'), { status: res.status, ...(typeof ec === 'string' ? { errorCode: ec } : {}) }) }
        return { status: res.status, headers: Object.fromEntries(res.headers), body }
      }
      networkClient = { sendGetRequestAsync: (u, o) => req(u, 'GET', o), sendPostRequestAsync: (u, o) => req(u, 'POST', o) }
    }
    const transport = networkClient, guarded = async <T>(fn: () => Promise<T>): Promise<T> => { try { const r = await fn(), st = (r as { status?: number }).status; if (typeof st === 'number' && st >= 400) upstreamStatus = st; return r } catch (e) { transportFailure = e; throw e } }
    const client = new ConfidentialClientApplication({ auth, system: { networkClient: { sendGetRequestAsync: (u, o) => guarded(() => transport.sendGetRequestAsync(u, o)), sendPostRequestAsync: (u, o) => guarded(() => transport.sendPostRequestAsync(u, o)) }, loggerOptions: { piiLoggingEnabled: false, loggerCallback: () => {} } } })
    const result = await client.acquireTokenByClientCredential({ scopes: [`${azureAudiences[resource]}/.default`] })
    if (!result?.accessToken || !result.expiresOn) throw diagnosticError('UPSTREAM_AUTH_FAILED', { stage: 'token acquisition', host: 'login.microsoftonline.com', message: 'The identity provider returned no usable access token.' })
    return { accessToken: result.accessToken, expiresAt: result.expiresOn.getTime(), secrets: [...secrets, result.accessToken] }
  } catch (e) {
    if (e instanceof ArtiumError) throw e
    const f = azureTokenFailure(transportFailure ?? e, transportFailure !== undefined, upstreamStatus); f.diagnostic = safeDiagnostic(f.diagnostic, secrets); throw f
  }
}

function azureTokenFailure(error: unknown, transport: boolean, status?: number): ArtiumError {
  const f = error as { errorCode?: string, errorMessage?: string, message?: string, code?: string, status?: number, cause?: { code?: string } }, text = [f?.errorCode, f?.errorMessage, f?.message, f?.code, f?.cause?.code].join(' '), host = 'login.microsoftonline.com'
  const providerCode = /\bAADSTS\d{4,8}\b/.exec(text)?.[0], toolCode = providerCode ?? (['invalid_client', 'temporarily_unavailable', 'server_error', 'slow_down'].includes(f?.errorCode ?? '') ? f.errorCode : undefined), structured = retestFields({ providerCode, upstreamStatus: f?.status ?? status })
  if (((f?.status ?? status) !== undefined && ![400, 401, 403].includes((f?.status ?? status)!)) || ['temporarily_unavailable', 'server_error'].includes(f?.errorCode ?? '')) return diagnosticError('TOOL_FAILED', { stage: 'token acquisition', host, message: 'The identity provider service could not complete token acquisition.', ...(toolCode ? { toolCode } : {}), ...structured, hint: 'Try again later and check identity provider service availability.' })
  const vc = certificateErrorCodePattern.exec(text)?.[0], rc = transport ? f?.cause?.code ?? f?.code : undefined
  if (vc === 'CERTIFICATE_PIN_MISMATCH') return diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, message: certificatePinMismatchMessage, toolCode: vc, ...structured })
  if (vc || /certificate verification|ERR_TLS/i.test(text)) return diagnosticError('UPSTREAM_TLS_FAILED', { stage: 'TLS', host, message: `TLS certificate verification failed contacting ${host}.`, ...(vc ? { toolCode: vc } : retestFields({ toolCode: isRuntimeTlsCode(rc) ? rc : undefined }, 'runtime')), ...structured, hint: 'Check the certificate chain and upstream trusted-CA configuration.' })
  if (transport && f?.status === undefined || /network|ENOTFOUND|ECONN|ETIMEDOUT|EAI_AGAIN|timeout|aborted/i.test(text)) return diagnosticError('UPSTREAM_NETWORK_FAILED', { stage: /ENOTFOUND|EAI_AGAIN|DNS/i.test(text) ? 'DNS' : 'token acquisition', host, message: `Token acquisition could not reach ${host}.`, ...structured, ...retestFields({ toolCode: rc }, 'runtime'), hint: 'Check DNS, routing, firewall rules and timeouts.' })
  if (/key|PEM|DECODER|crypto/i.test(text) && !providerCode) return diagnosticError('CREDENTIAL_INVALID', { stage: 'configuration', message: 'Invalid credential field: privateKey.' })
  return diagnosticError('UPSTREAM_AUTH_FAILED', { stage: 'token acquisition', host, message: 'The identity provider rejected token acquisition.', ...(toolCode ? { toolCode } : {}), ...structured, hint: providerCode && azureAdvice[providerCode] || 'Check the tenant, application credential and permissions.' })
}
