import type { toolSchema } from './api.js'

/**
 * The credential fields of each tool that hold no secret, as `GET /v1/admin/tools/:tool/schema` and the tool's certificate settings name them.
 * The CLI checks a typed name against this list before any request. A test keeps it equal to the credential schemas.
 */
export const credentialFields: Record<typeof toolSchema.options[number], readonly string[]> = {
  'falcon-axi': ['clientId', 'region', 'memberCid'],
  'vectra-axi': ['kind', 'auth', 'origin', 'apiVersion', 'clientId', 'applianceRelease', 'caBundle'],
  'az-axi': ['auth', 'tenantId', 'clientId', 'thumbprintSha256'],
  'mg-axi': ['mode', 'auth', 'tenantId', 'clientId', 'cloud', 'sensitiveAreas', 'allowDeviceCode', 'thumbprint', 'thumbprintSha256'],
  'ldap-axi': ['auth', 'url', 'bindDn', 'base', 'pageSize', 'startTls', 'tlsMaxVersion', 'caFile'],
  'ado-axi': ['auth', 'org', 'project', 'tenantId', 'clientId'],
  'awx-axi': ['signIn', 'origin', 'username'],
  'tenable-axi': ['origin'],
  'hybrid-axi': ['origin'],
  'checkpoint-axi': ['region', 'clientId', 'saas', 'scope', 'downloads'],
  'beyondtrust-axi': ['host', 'clientId', 'downloads'],
  'gh-axi': ['auth', 'origin', 'appId', 'installationId', 'repositories', 'permissions'],
  'unifi-axi': ['origin', 'siteId', 'apiContract', 'tls'],
  'proxmox-axi': ['auth', 'origin', 'tokenId', 'userId', 'caBundle', 'certificatePin'],
  'technitium-axi': ['auth', 'origin', 'tokenKind', 'username', 'caFile', 'tlsServerName'],
  'shodan-axi': ['auth', 'origin'],
  'gitea-axi': ['origin', 'tokenOrigin'],
  'kubernetes-axi': ['auth', 'origin', 'namespace', 'clientCertificate', 'certificateAuthority', 'tlsServerName'],
  'ssh-axi': [],
  'ha-axi': ['origin'],
  'rest-axi': ['baseUrl', 'defaultHeaders', 'allowPatterns', 'denyPatterns', 'docsUrls', 'openApiUrl', 'skill', 'timeoutMs', 'maxResponseBytes'],
}

export interface StructuredField { type: 'object' | 'array', items?: object, [keyword: string]: unknown }
const allowSwitch = { type: 'object', additionalProperties: false, required: ['allow'], properties: { allow: { type: 'boolean' } } } as const
/**
 * The JSON schemas of the fields above that hold an object or a list. The CLI checks a typed value against them before it shows or sends it.
 * REST instances have their own schema in rest-axi.ts. A test keeps these equal to the credential schemas a save uses.
 */
export const structuredCredentialFields = {
  'gh-axi': {
    repositories: { type: 'array', minItems: 1, maxItems: 500, uniqueItems: true, items: { type: 'string', pattern: '^[A-Za-z0-9_.-]+$' } },
    permissions: { type: 'object', minProperties: 1, propertyNames: { pattern: '^[a-z][a-z_]*$' }, additionalProperties: { enum: ['read', 'write'] } },
  },
  'mg-axi': { sensitiveAreas: { type: 'array', maxItems: 0 } },
  'checkpoint-axi': { downloads: allowSwitch },
  'beyondtrust-axi': { downloads: allowSwitch },
  'unifi-axi': { tls: { type: 'object', additionalProperties: false, required: ['trustedCertificatePem', 'peerFingerprintSha256'], properties: {
    trustedCertificatePem: { type: 'string', pattern: '^\\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\s]+-----END CERTIFICATE-----\\s*$' },
    peerFingerprintSha256: { type: 'string', pattern: '^[A-Fa-f0-9]{64}$' },
    connectAddress: { oneOf: [{ type: 'string', format: 'ipv4' }, { type: 'string', format: 'ipv6' }] },
  } } },
  'proxmox-axi': { certificatePin: { type: 'object', additionalProperties: false, required: ['sha256', 'origin'], properties: {
    sha256: { type: 'string', pattern: '^[a-fA-F0-9]{64}$' }, origin: { type: 'string', pattern: '^https://[^/?#@]+$' }, replaceHostname: { type: 'boolean' },
  } } },
} as const satisfies Partial<Record<keyof typeof credentialFields, Record<string, StructuredField>>>
