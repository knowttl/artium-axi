import { z } from 'zod'
import { nativeSettingsSchemas } from '../shared/api.js'
import { createRestUrlSchema } from '../shared/rest-axi.js'
import type { ToolName } from './store/credential-store.js'
import checkpoint from '../../tools/inventories/checkpoint-axi.json' with { type: 'json' }
import { diagnosticError } from './health/diagnostic.js'

const restEndpointUrl = createRestUrlSchema(true)
const restEndpoints = z.object({ baseUrl: restEndpointUrl, auth: z.object({ type: z.string(), tokenUrl: restEndpointUrl.optional() }).optional() })
const originTools = new Set<ToolName>(['kubernetes-axi', 'vectra-axi', 'awx-axi', 'unifi-axi', 'proxmox-axi', 'technitium-axi', 'shodan-axi', 'gitea-axi', 'ha-axi'])
const falconRegions: Record<string, string> = { 'us-1': 'api.crowdstrike.com', 'us-2': 'api.us-2.crowdstrike.com', 'eu-1': 'api.eu-1.crowdstrike.com', 'us-gov-1': 'api.laggar.gcw.crowdstrike.com', 'us-gov-2': 'api.us-gov-2.crowdstrike.mil' }

export function toolEndpoints(tool: ToolName, credential: Record<string, unknown>): URL[] {
  if (tool === 'rest-axi') {
    const { baseUrl, auth } = restEndpoints.parse(credential), endpoints = [new URL(baseUrl)]
    if (auth?.type === 'oauth2-client-credentials' && auth.tokenUrl) { const t = new URL(auth.tokenUrl); if (t.origin !== endpoints[0].origin) endpoints.push(t) }
    return endpoints.filter(e => e.protocol === 'https:')
  }
  if (originTools.has(tool)) return [new URL(String(credential.origin))]
  if (tool === 'gh-axi') {
    const origin = new URL(String(credential.origin))
    return [origin, origin.hostname === 'github.com' ? new URL('https://api.github.com') : origin.hostname.endsWith('.ghe.com') ? new URL(`https://api.${origin.hostname}`) : new URL('/api/v3', origin)]
  }
  if (tool === 'beyondtrust-axi') return [new URL(`https://${credential.host}`)]
  if (tool === 'checkpoint-axi') {
    const origin = checkpoint.regions[credential.region as keyof typeof checkpoint.regions]
    if (!origin) throw diagnosticError('CREDENTIAL_INVALID', { stage: 'configuration', message: 'Invalid credential field: region.' })
    return [new URL(origin)]
  }
  if (tool === 'hybrid-axi') return [new URL('https://hybrid-analysis.com')]
  if (tool === 'tenable-axi') return [new URL('https://cloud.tenable.com')]
  if (tool === 'ldap-axi') return [new URL(String(credential.url))]
  if (tool === 'ado-axi') return [...(credential.auth === 'client-secret' ? ['login.microsoftonline.com'] : []), 'dev.azure.com', 'vsrm.dev.azure.com', 'vssps.dev.azure.com', 'almsearch.dev.azure.com'].map(h => new URL(`https://${h}`))
  if (tool === 'mg-axi') return ['login.microsoftonline.com', 'graph.microsoft.com'].map(h => new URL(`https://${h}`))
  if (tool === 'az-axi') {
    const d = nativeSettingsSchemas['az-axi'].shape.tlsDestinations.parse(credential.tlsDestinations)
    return [...new Set(['login.microsoftonline.com', 'management.azure.com', 'graph.microsoft.com', 'api.loganalytics.io',
      ...(d?.storageAccounts ?? []).map(n => `${n}.blob.core.windows.net`), ...(d?.keyVaults ?? []).map(n => `${n}.vault.azure.net`), ...(d?.registries ?? []).map(n => `${n}.azurecr.io`),
    ])].map(h => new URL(`https://${h}`))
  }
  const region = String(credential.region)
  const host = Object.entries(falconRegions).find(([n, h]) => region === n || region === `https://${h}` || region === `https://${h}/`)?.[1]
  if (!host) throw diagnosticError('CREDENTIAL_INVALID', { stage: 'configuration', message: 'Invalid credential field: region.' })
  return [new URL(`https://${host}`)]
}
