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

/** What each credential setting that is a JSON object accepts: only these names, or any name with one of these values. The same test keeps it equal to the credential schemas. */
export const credentialObjectFields: Partial<Record<keyof typeof credentialFields, Readonly<Record<string, { names: readonly string[] } | { values: readonly string[] }>>>> = {
  'checkpoint-axi': { downloads: { names: ['allow'] } },
  'beyondtrust-axi': { downloads: { names: ['allow'] } },
  'gh-axi': { permissions: { values: ['read', 'write'] } },
  'unifi-axi': { tls: { names: ['trustedCertificatePem', 'peerFingerprintSha256', 'connectAddress'] } },
  'proxmox-axi': { certificatePin: { names: ['sha256', 'origin', 'replaceHostname'] } },
}
