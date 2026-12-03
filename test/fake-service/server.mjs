import { createServer } from 'node:https'
import { verify, X509Certificate } from 'node:crypto'
import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parse } from 'yaml'
const { hybridResponse } = await import(existsSync(new URL('./hybrid.js', import.meta.url)) ? './hybrid.js' : './hybrid.ts')
const { beyondtrustResponse } = await import(existsSync(new URL('./beyondtrust.js', import.meta.url)) ? './beyondtrust.js' : './beyondtrust.ts')
const { checkpointResponse } = await import(existsSync(new URL('./checkpoint.js', import.meta.url)) ? './checkpoint.js' : './checkpoint.ts')
import { shodanWrites } from './shodan-writes.mjs'
import { adoArtifactZip, adoLargeArtifactBytes } from './ado-artifact.mjs'
const { kubernetesBytes } = await import(existsSync(new URL('./kubernetes-bytes.js', import.meta.url))
  ? './kubernetes-bytes.js' : './kubernetes-bytes.ts')
const { unifiController } = await import(existsSync(new URL('./unifi.js', import.meta.url)) ? './unifi.js' : './unifi.ts')
const { proxmoxController } = await import(existsSync(new URL('./proxmox.js', import.meta.url)) ? './proxmox.js' : './proxmox.ts')
const { homeAssistantController } = await import(existsSync(new URL('./home-assistant.js', import.meta.url)) ? './home-assistant.js' : './home-assistant.ts')

function authorizationScheme(header) {
  if (typeof header !== 'string') return 'none'
  if (header.startsWith('Basic ')) return 'Basic'
  if (header.startsWith('Bearer ')) return 'Bearer'
  return 'none'
}

function basicPassword(header) {
  if (authorizationScheme(header) !== 'Basic') return ''
  const decoded = Buffer.from(header.slice('Basic '.length), 'base64').toString('utf8')
  const separator = decoded.indexOf(':')
  return separator === -1 ? '' : decoded.slice(separator + 1)
}

export async function createFakeService({ certs = '/certs', port = 0, host = '127.0.0.1', onHeldRequest } = {}) {
  const giteaBytes = Buffer.from([0, 255, 13, 10, 127, 1])
  const githubAppPublicKey = new X509Certificate(readFileSync(join(certs, 'server.crt'))).publicKey
  const activeTimers = new Set()
  const activeSockets = new Set()
  const activeResponses = new Set()
  const activeUpgrades = new Set()
  let stateGeneration = 0
  let heldRequestHandler = onHeldRequest
  const notifyHeldRequest = () => { heldRequestHandler?.() }

  let requests
  let shodanDnsMore
  let shodanHoldDns
  let shodanReleaseDns
  let unifi
  let shodanWriteRoutes
  let proxmox
  let homeAssistant
  let resources
  let awxAssociations
  let awxTokens
  let awxDeleted
  let mutations
  let basicAuthEnabled
  let awxConfigurationAllowed
  let awxDropWrite
  let awxBulkDeleteResponse
  let awxTokenResponse
  let awxHoldToken
  let awxTokenRelease
  let awxStdoutPadding
  let awxStdoutStatus
  let awxStdoutText
  let githubDeviceScenario
  let githubDevicePolls
  let falconRedirect
  let falconDropSearch
  let falconHoldRtr
  let falconTrafficExclusions
  let kubernetesFailure
  let kubernetesTokenRequests
  let kubernetesDropToken
  let shodanScanDrop
  let shodanStreamFail
  let shodanScanWaitStream
  let shodanCountWait
  let shodanDiscarded
  let shodanScanStream
  let kubernetesConfigMaps
  let giteaIssue
  let giteaDropWrite
  let technitiumDropWrite
  let technitiumBlocking
  let giteaValues
  let giteaAssets
  let byteEvidence

  function resetState() {
    const generation = ++stateGeneration
    for (const timer of activeTimers) clearTimeout(timer)
    activeTimers.clear()
    byteEvidence?.reset?.()
    const generationRequests = []
    requests = generationRequests
    const record = event => { if (generation === stateGeneration) generationRequests.push(event) }
    const generationHeld = () => { if (generation === stateGeneration) notifyHeldRequest() }
    shodanDnsMore = false
    shodanHoldDns = false
    shodanReleaseDns = undefined
    unifi = unifiController(record)
    shodanWriteRoutes = shodanWrites(record, generationHeld)
    proxmox = proxmoxController(record)
    homeAssistant = homeAssistantController(record)
    resources = new Map()
    awxAssociations = new Map()
    awxTokens = new Map([[7, 'CANARY-awx-minted-token']])
    awxDeleted = new Set()
    mutations = 0
    basicAuthEnabled = true
    awxConfigurationAllowed = true
    awxDropWrite = false
    awxBulkDeleteResponse = 'valid'
    awxTokenResponse = 'valid'
    awxHoldToken = false
    awxTokenRelease = undefined
    awxStdoutPadding = 0
    awxStdoutStatus = 200
    awxStdoutText = undefined
    githubDeviceScenario = 'success'
    githubDevicePolls = 0
    falconRedirect = 'none'
    falconDropSearch = false
    falconHoldRtr = false
    falconTrafficExclusions = new Set(['192.0.2.10', '192.0.2.20', '192.0.2.30'])
    kubernetesFailure = undefined
    kubernetesTokenRequests = 0
    kubernetesDropToken = false
    shodanScanDrop = false
    shodanStreamFail = false
    shodanScanWaitStream = false
    shodanCountWait = false
    shodanDiscarded = 2
    shodanScanStream = undefined
    kubernetesConfigMaps = new Map(['synthetic-config', 'synthetic-second'].map(name => [name, {
      apiVersion: 'v1', kind: 'ConfigMap', metadata: { name, namespace: 'synthetic', uid: `uid-${name}`, resourceVersion: '1' }, data: { mode: 'initial' },
    }]))
    giteaIssue = { id: 42, number: 42, title: 'Synthetic issue', state: 'open', body: 'Synthetic issue body',
      user: { id: 1, login: 'synthetic-reader' }, token: 'CANARY-upstream-token' }
    giteaDropWrite = false
    technitiumDropWrite = false
    technitiumBlocking = false
    giteaValues = new Map()
    giteaAssets = [{ id: 77, uuid: '11111111-1111-4111-8111-111111111111', name: 'asset.bin', size: giteaBytes.length }]
  }

  resetState()
const server = createServer({ key: readFileSync(join(certs, 'server.key')), cert: readFileSync(join(certs, 'server.crt')),
  ca: readFileSync(join(certs, 'ca.crt')), requestCert: true, rejectUnauthorized: false }, (req, res) => {
  activeResponses.add(res)
  res.once('close', () => activeResponses.delete(res))
  const url = new URL(req.url, `https://${req.headers.host}`)
  res.setHeader('content-type', 'application/json')
  if (url.pathname === '/__shodan/scan-drop') { shodanScanDrop = url.searchParams.get('enabled') !== 'false'; res.end('{}'); return }
  if (url.pathname === '/__shodan/dns-more') { shodanDnsMore = true; res.end('{}'); return }
  if (url.pathname === '/__shodan/hold-dns') { shodanHoldDns = true; res.end('{}'); return }
  if (url.pathname === '/__shodan/release-dns') { shodanHoldDns = false; shodanReleaseDns?.(); res.end('{}'); return }
  if (url.pathname === '/__shodan/stream-fail') { shodanStreamFail = url.searchParams.get('enabled') !== 'false'; res.end('{}'); return }
  if (url.pathname === '/__shodan/scan-wait-stream') { shodanScanWaitStream = true; res.end('{}'); return }
  if (url.pathname === '/__shodan/count-wait') { shodanCountWait = true; res.end('{}'); return }
  if (url.pathname === '/__shodan/stream-loss') { shodanDiscarded = Number(url.searchParams.get('count')); res.end('{}'); return }
  if (url.pathname === '/shodan/scan' && req.method === 'POST') {
    req.resume()
    if (url.searchParams.get('key') !== 'CANARY-shodan-key') { res.writeHead(401); res.end('{}'); return }
    if (shodanScanDrop) { req.socket.destroy(); return }
    const receipt = JSON.stringify({ id: 'synthetic-scan', count: 1, credits_left: 9 })
    if (shodanScanWaitStream) shodanScanStream.once('close', () => res.end(receipt))
    shodanScanStream?.write(shodanStreamFail ? 'invalid json\n'
      : JSON.stringify({ ip_str: '192.0.2.1', port: 80, transport: 'tcp', timestamp: '2026-01-01T00:00:01Z', data: 'scan-result' }) + '\n')
    if (!shodanScanWaitStream) res.end(receipt)
    return
  }
  if (url.pathname === '/shodan/banners') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    shodanScanStream = res
    res.write(JSON.stringify({ ip_str: '192.0.2.1', port: 443, transport: 'tcp', timestamp: '2026-01-01T00:00:00Z', data: 'synthetic',
      api_key: 'CANARY-upstream-secret', metadata: { token: 'CANARY-minted-secret' } }) + '\n')
    res.write(JSON.stringify({ event: 'debug', discarded: shodanDiscarded }) + '\n')
    const active = setTimeout(() => { activeTimers.delete(active); res.write(JSON.stringify({ ip_str: '192.0.2.1', port: 443, transport: 'tcp',
      timestamp: '2026-01-01T00:00:09Z', data: 'synthetic' }) + '\n') }, 9000)
    const continued = setTimeout(() => { activeTimers.delete(continued); res.write(JSON.stringify({ ip_str: '192.0.2.2', port: 443, transport: 'tcp',
      timestamp: '2026-01-01T00:00:11Z', data: 'synthetic' }) + '\n') }, 11000)
    activeTimers.add(active)
    activeTimers.add(continued)
    res.once('close', () => {
      clearTimeout(active); clearTimeout(continued)
      activeTimers.delete(active); activeTimers.delete(continued)
    })
    return
  }
  if (url.pathname === '/192.0.2.1') {
    requests.push({ method: req.method, path: url.pathname, parameters: [...url.searchParams.keys()] })
    res.end(JSON.stringify({ ip: '192.0.2.1', ports: [443], cpes: [], hostnames: [], tags: [], vulns: [] }))
    return
  }
  if (['/shodan/protocols', '/shodan/scans', '/shodan/scan/synthetic-scan'].includes(url.pathname)) {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    const job = { id: 'synthetic-scan', status: 'DONE', api_key: 'CANARY-issued-secret' }
    res.end(JSON.stringify(url.pathname === '/shodan/protocols' ? { https: 'HTTPS', api_key: 'CANARY-issued-secret' }
      : url.pathname === '/shodan/scans' ? { matches: [job], total: 1, api_key: 'CANARY-issued-secret' } : job))
    return
  }
  if (url.pathname === '/shodan/data' || url.pathname === '/shodan/data/synthetic') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    res.end(JSON.stringify(url.pathname === '/shodan/data'
      ? [{ name: 'synthetic', description: 'Synthetic dataset', token: 'CANARY-dataset-secret' }]
      : [{ name: 'synthetic.json', size: 42, url: 'https://example.test/CANARY-signed-url', token: 'CANARY-dataset-secret' }]))
    return
  }
  if (url.pathname === '/shodan/host/count') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    if (shodanCountWait) { notifyHeldRequest(); return }
    res.end(JSON.stringify({ total: 2, facets: { port: [{ value: 443, count: 2 }] } }))
    return
  }
  if (url.pathname === '/notifier/provider') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    res.end(JSON.stringify({ email: { required: ['token'], args: { token: 'CANARY-notifier-secret' } } }))
    return
  }
  if (url.pathname === '/shodan/query' || url.pathname === '/api/v1/search/filters') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    res.end(JSON.stringify(url.pathname === '/shodan/query'
      ? { matches: [{ title: 'Synthetic', query: 'port:443' }], total: 1 }
      : ['country', 'port']))
    return
  }
  if (url.pathname === '/shodan/host/192.0.2.1') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    res.end(JSON.stringify({ ip_str: '192.0.2.1', ports: [443], data: [], api_key: 'CANARY-issued-secret' }))
    return
  }
  if (url.pathname === '/shodan/host/search' || url.pathname === '/dns/domain/example.test') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    const respond = () => res.end(JSON.stringify(url.pathname === '/shodan/host/search'
      ? { total: url.searchParams.get('query') === 'port:many' ? 250 : 1, matches: [{ ip_str: '192.0.2.1', port: 443, transport: 'tcp', timestamp: '2026-01-01T00:00:00Z', data: 'synthetic' }] }
      : { domain: 'example.test', data: [{ type: 'A', value: '192.0.2.1' }], more: shodanDnsMore }))
    if (url.pathname === '/dns/domain/example.test' && shodanHoldDns) { shodanReleaseDns = respond; notifyHeldRequest() } else respond()
    return
  }
  if (url.pathname === '/api-info' || url.pathname === '/account/profile') {
    const canaryReceived = url.searchParams.get('key') === 'CANARY-shodan-key'
    requests.push({ method: req.method, path: url.pathname, canaryReceived, parameters: [...url.searchParams.keys()] })
    if (!canaryReceived || req.method !== 'GET') { res.writeHead(401); res.end('{}'); return }
    res.end(JSON.stringify(url.pathname === '/api-info'
      ? { plan: 'synthetic', query_credits: 20, scan_credits: 98, monitored_ips: 256,
        usage_limits: { query_credits: -1, scan_credits: -1, monitored_ips: -1 } }
      : { member: false, credits: 7, display_name: null, created: '2026-01-01' }))
    return
  }
  if (shodanWriteRoutes(req, res, url)) return
  if (homeAssistant(req, res, url)) return
  if (unifi(req, res, url)) return
  if (proxmox(req, res, url)) return
  if (url.pathname === '/__kubernetes/bytes') { res.end(JSON.stringify(byteEvidence())); return }
  if (url.pathname === '/__kubernetes/credentials') { res.end(JSON.stringify({ requests: kubernetesTokenRequests })); return }
  if (url.pathname === '/__kubernetes/control') {
    const name = url.searchParams.get('name')
    if (url.searchParams.get('mode') === 'credential-drop') kubernetesDropToken = true
    else if (url.searchParams.get('mode') === 'bump') {
      const current = kubernetesConfigMaps.get(name)
      current.metadata.resourceVersion = String(Number(current.metadata.resourceVersion) + 1)
    } else kubernetesFailure = { mode: url.searchParams.get('mode'), name }
    res.end('{}'); return
  }
  if (['/version', '/api', '/apis', '/api/v1'].includes(url.pathname)
    || /^\/apis\/(apps|authorization\.k8s\.io|authentication\.k8s\.io)(\/|$)/.test(url.pathname)
    || url.pathname.startsWith('/api/v1/namespaces/synthetic/')) {
    const canaryReceived = req.headers.authorization === 'Bearer CANARY-kubernetes-token'
      || req.socket.authorized && req.socket.getPeerCertificate().subject?.CN === 'synthetic-kubernetes-client'
    const recorded = { method: req.method, path: url.pathname, canaryReceived }
    requests.push(recorded)
    if (!canaryReceived) { res.writeHead(401); res.end(JSON.stringify({ kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Unauthorized', code: 401 })); return }
    if (url.searchParams.get('watch') === 'true' && url.pathname === '/api/v1/namespaces/synthetic/pods') {
      const event = JSON.stringify({ type: 'ADDED', object: { apiVersion: 'v1', kind: 'Pod',
        metadata: { name: 'synthetic-pod', namespace: 'synthetic', resourceVersion: '18' }, status: { phase: 'Running' } } }) + '\n'
      if (kubernetesFailure?.mode === 'hold-watch') res.write(event)
      else res.end(event)
      return
    }
    if (/^\/api\/v1\/namespaces\/synthetic\/configmaps(?:\/|$)/.test(url.pathname)) {
      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        const payload = body ? JSON.parse(body) : {}
        const name = req.method === 'POST' ? payload.metadata.name : url.pathname.split('/')[6]
          ?? (req.method === 'DELETE' ? url.searchParams.get('fieldSelector')?.replace(/^metadata\.name=/, '') : undefined)
        const current = kubernetesConfigMaps.get(name)
        const failure = (code, reason) => { res.writeHead(code); res.end(JSON.stringify({ kind: 'Status', apiVersion: 'v1', status: 'Failure', reason, code })) }
        if (req.method === 'GET') {
          if (!name) res.end(JSON.stringify({ kind: 'ConfigMapList', apiVersion: 'v1', metadata: { resourceVersion: '1' }, items: [...kubernetesConfigMaps.values()] }))
          else if (current) res.end(JSON.stringify(current))
          else failure(404, 'NotFound')
          return
        }
        const dryRun = url.searchParams.get('dryRun') === 'All'
        const preconditions = req.method === 'DELETE' ? payload.preconditions : payload.metadata
        recorded.dryRun = dryRun
        if (current && req.method !== 'POST' && (preconditions?.uid !== current.metadata.uid || preconditions?.resourceVersion !== current.metadata.resourceVersion)) {
          failure(409, 'Conflict'); return
        }
        if (req.method === 'POST' && current) { failure(409, 'AlreadyExists'); return }
        if (req.method !== 'POST' && !current) { failure(404, 'NotFound'); return }
        if (kubernetesFailure?.mode === 'deny' && kubernetesFailure.name === name && !dryRun) { kubernetesFailure = undefined; failure(403, 'Forbidden'); return }
        if (req.method === 'DELETE') {
          if (!dryRun) { kubernetesConfigMaps.delete(name); mutations++ }
          res.end(JSON.stringify({ kind: 'Status', apiVersion: 'v1', status: 'Success' })); return
        }
        const result = { ...current, ...payload, metadata: { ...current?.metadata, ...payload.metadata, name, namespace: 'synthetic',
          uid: current?.metadata.uid ?? `uid-${name}`, resourceVersion: String(Number(current?.metadata.resourceVersion ?? 0) + 1) } }
        if (!dryRun) { kubernetesConfigMaps.set(name, result); mutations++ }
        if (kubernetesFailure?.mode === 'drop' && kubernetesFailure.name === name && !dryRun) { kubernetesFailure = undefined; req.socket.destroy(); return }
        res.writeHead(req.method === 'POST' ? 201 : 200)
        res.end(JSON.stringify(result))
      })
      return
    }
    const groups = [['apps', 'v1'], ['authorization.k8s.io', 'v1'], ['authentication.k8s.io', 'v1']]
    const resource = (name, kind, namespaced, shortNames = []) => ({ name, singularName: kind.toLowerCase(), namespaced, kind, shortNames, verbs: ['get', 'list', 'create'] })
    let value
    if (url.pathname === '/version') value = { major: '1', minor: '32', gitVersion: 'v1.32.2' }
    else if (url.pathname === '/api') value = { kind: 'APIVersions', apiVersion: 'v1', versions: ['v1'] }
    else if (url.pathname === '/apis') value = { kind: 'APIGroupList', apiVersion: 'v1', groups: groups.map(([name, version]) => ({
      name, versions: [{ groupVersion: `${name}/${version}`, version }], preferredVersion: { groupVersion: `${name}/${version}`, version } })) }
    else if (url.pathname === '/api/v1') value = { kind: 'APIResourceList', apiVersion: 'v1', groupVersion: 'v1', resources: [resource('pods', 'Pod', true, ['po']), resource('secrets', 'Secret', true), resource('serviceaccounts', 'ServiceAccount', true, ['sa']),
      { ...resource('configmaps', 'ConfigMap', true, ['cm']), verbs: ['get', 'list', 'create', 'patch', 'update', 'delete'] }] }
    else if (url.pathname === '/apis/apps/v1') value = { kind: 'APIResourceList', apiVersion: 'v1', groupVersion: 'apps/v1', resources: [resource('deployments', 'Deployment', true, ['deploy'])] }
    else if (url.pathname === '/apis/authorization.k8s.io/v1') value = { kind: 'APIResourceList', apiVersion: 'v1', groupVersion: 'authorization.k8s.io/v1', resources: [resource('selfsubjectaccessreviews', 'SelfSubjectAccessReview', false)] }
    else if (url.pathname === '/apis/authentication.k8s.io/v1') value = { kind: 'APIResourceList', apiVersion: 'v1', groupVersion: 'authentication.k8s.io/v1', resources: [resource('selfsubjectreviews', 'SelfSubjectReview', false)] }
    else if (req.method === 'POST' && /\/selfsubject(?:access)?reviews$/.test(url.pathname)) {
      req.resume()
      value = url.pathname.endsWith('/selfsubjectaccessreviews')
        ? { apiVersion: 'authorization.k8s.io/v1', kind: 'SelfSubjectAccessReview', status: { allowed: true } }
        : { apiVersion: 'authentication.k8s.io/v1', kind: 'SelfSubjectReview', status: { userInfo: { username: 'synthetic-reader', groups: ['synthetic-readers'] } } }
    } else if (req.method === 'GET' && url.pathname === '/api/v1/namespaces/synthetic/serviceaccounts/synthetic-account') {
      value = { apiVersion: 'v1', kind: 'ServiceAccount', metadata: { name: 'synthetic-account', namespace: 'synthetic', uid: 'uid-synthetic-account', resourceVersion: '1' } }
    } else if (req.method === 'POST' && url.pathname === '/api/v1/namespaces/synthetic/serviceaccounts/synthetic-account/token') {
      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        const tokenRequest = JSON.parse(body)
        kubernetesTokenRequests++; mutations++
        if (kubernetesDropToken) { kubernetesDropToken = false; req.socket.destroy(); return }
        res.writeHead(201)
        res.end(JSON.stringify({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenRequest', status: {
          token: 'CANARY-issued-kubernetes-token', expirationTimestamp: new Date(Date.now() + tokenRequest.spec.expirationSeconds * 1000).toISOString(),
        } }))
      }); return
    } else if (req.method === 'GET' && url.pathname === '/api/v1/namespaces/synthetic/pods/synthetic-pod') {
      value = { apiVersion: 'v1', kind: 'Pod', metadata: { name: 'synthetic-pod', namespace: 'synthetic', uid: 'uid-synthetic-pod', resourceVersion: '1' },
        spec: { containers: [{ name: 'synthetic-container', image: 'synthetic.invalid/image:fake' }] }, status: { phase: 'Running' } }
    } else if (req.method === 'GET' && url.pathname === '/api/v1/namespaces/synthetic/pods/synthetic-pod/log') {
      res.setHeader('content-type', 'text/plain'); res.end('Synthetic pod log\n'); return
    } else if (req.method === 'GET' && /\/(pods|secrets|deployments)$/.test(url.pathname)) {
      const type = url.pathname.split('/').at(-1)
      const kind = { pods: 'Pod', secrets: 'Secret', deployments: 'Deployment' }[type]
      const apiVersion = type === 'deployments' ? 'apps/v1' : 'v1'
      value = { apiVersion, kind: kind + 'List', metadata: { resourceVersion: '17' }, items: [{ apiVersion, kind,
        metadata: { name: `synthetic-${kind.toLowerCase()}`, namespace: 'synthetic' },
        ...(type === 'pods' ? { status: { phase: 'Running' } } : type === 'deployments' ? { spec: { replicas: 2 }, status: { availableReplicas: 2 } }
          : { data: { token: Buffer.from('CANARY-never-public-secret').toString('base64') } }) }] }
    } else { res.writeHead(403); value = { kind: 'Status', apiVersion: 'v1', status: 'Failure', reason: 'Forbidden', code: 403 } }
    res.end(JSON.stringify(value))
    return
  }
  if (url.pathname === '/__technitium/drop-write') { technitiumDropWrite = true; res.end('{}'); return }
  if (['/api/status', '/api/user/session/get', '/api/zones/export', '/api/logs/export', '/api/admin/ldap/get', '/api/admin/cluster/primary/transferConfig',
    '/api/settings/backup', '/api/allowed/export', '/api/blocked/export', '/api/logs/download',
    '/api/allowed/add', '/api/dnsClient/resolve', '/api/admin/sessions/createToken', '/api/settings/get', '/api/settings/set',
    '/api/apps/config/set', '/api/zones/import', '/api/admin/users/create', '/api/user/createToken'].includes(url.pathname)) {
    const canaryReceived = req.headers.authorization === 'Bearer CANARY-technitium-token'
    let body = ''
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      requests.push({ method: req.method, path: url.pathname, canaryReceived, fields: Object.fromEntries(new URLSearchParams(body)),
        ...(url.pathname === '/api/zones/import' ? { uploadedText: body } : {}) })
      if (req.method !== 'POST' || (url.pathname !== '/api/status' && !canaryReceived)) { res.writeHead(401); res.end('{}'); return }
      if (url.pathname === '/api/status') res.end(JSON.stringify({ status: 'ok', server: 'Technitium DNS', hasDefaultCredentials: false, ssoEnabled: false }))
      else if (url.pathname === '/api/user/session/get') res.end(JSON.stringify({ status: 'ok', username: 'synthetic-reader', token: 'CANARY-returned-session', tokenName: 'synthetic-api', info: { version: '14.0', permissions: { zones: { canView: true } } } }))
      else if (url.pathname === '/api/admin/ldap/get') res.end(JSON.stringify({ status: 'ok', response: { ldapEnabled: false, ldapBindPassword: 'CANARY-ldap-password' } }))
      else if (url.pathname === '/api/allowed/add') {
        if (technitiumDropWrite) { technitiumDropWrite = false; req.socket.destroy(); return }
        res.end(JSON.stringify({ status: 'ok', response: { domain: 'synthetic.test' } }))
      }
      else if (url.pathname === '/api/dnsClient/resolve') res.end(JSON.stringify({ status: 'ok', response: { result: { answers: [] } } }))
      else if (url.pathname === '/api/admin/sessions/createToken') res.end(JSON.stringify({ status: 'ok', response: {
        username: 'synthetic-user', tokenName: 'synthetic-token', token: 'CANARY-technitium-minted' } }))
      else if (url.pathname === '/api/settings/get') res.end(JSON.stringify({ status: 'ok', response: { enableBlocking: technitiumBlocking } }))
      else if (url.pathname === '/api/settings/set') {
        technitiumBlocking = new URLSearchParams(body).get('enableBlocking') === 'true'
        res.end(JSON.stringify({ status: 'ok', response: { enableBlocking: technitiumBlocking } }))
      }
      else if (url.pathname === '/api/user/createToken') res.end(JSON.stringify({ status: 'ok', username: 'synthetic-user', token: 'CANARY-technitium-selected-session-minted' }))
      else if (['/api/apps/config/set', '/api/zones/import', '/api/admin/users/create'].includes(url.pathname)) res.end(JSON.stringify({ status: 'ok', response: {} }))
      else if (url.pathname === '/api/zones/export') {
        res.setHeader('content-type', 'text/plain')
        res.end('synthetic.test. IN TXT "CANARY-technitium-token"\n')
      } else if (url.pathname === '/api/logs/export') {
        res.setHeader('content-type', 'text/csv')
        res.end('name,result\r\nsynthetic.test,CANARY-confidential-result\r\n')
      } else if (['/api/allowed/export', '/api/blocked/export', '/api/logs/download'].includes(url.pathname)) {
        res.setHeader('content-type', 'text/plain')
        res.end('synthetic.test\n')
      } else {
        res.setHeader('content-type', 'application/zip')
        res.setHeader('last-modified', 'Mon, 02 Nov 2026 00:00:00 GMT')
        res.end(Buffer.from('504b0506000000000000000000000000000000000000', 'hex'))
      }
    })
    return
  }
  if (url.pathname === '/__gitea/drop-write') { giteaDropWrite = true; res.end('{}'); return }
  if (url.pathname === '/__falcon/redirect') { falconRedirect = url.searchParams.get('mode'); res.end('{}'); return }
  if (url.pathname === '/__falcon/drop-search') { falconDropSearch = true; res.end('{}'); return }
  if (url.pathname === '/__falcon/hold-rtr') { falconHoldRtr = url.searchParams.get('enabled') === 'true'; res.end('{}'); return }
  if (/^\/api\/v1\/(?:repos\/example\/project|orgs\/example)\/actions\/(?:secrets|variables)(?:\/[^/]+)?$/.test(url.pathname)) {
    const canaryReceived = req.headers.authorization === 'token CANARY-gitea-token'
    requests.push({ method: req.method, path: url.pathname, canaryReceived })
    if (!canaryReceived) { res.writeHead(401); res.end('{}'); return }
    const selected = /\/(secrets|variables)(?:\/([^/]+))?$/.exec(url.pathname)
    const collection = url.pathname.slice(0, selected.index) + '/' + selected[1]
    const values = giteaValues.get(collection) ?? new Map([['CONTROL', 'Synthetic control']])
    giteaValues.set(collection, values)
    if (req.method === 'GET') {
      const rows = [...values].map(([name, data]) => ({ name, ...(selected[1] === 'variables' ? { data } : {}) }))
      res.end(JSON.stringify(selected[2] ? rows.find(row => row.name === selected[2]) : rows))
    } else {
      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        if (req.method === 'DELETE') values.delete(selected[2])
        else { const payload = JSON.parse(body); values.set(selected[2], payload.data ?? payload.value) }
        mutations++; res.writeHead(204); res.end()
      })
    }
    return
  }
  if (/^\/api\/v1\/repos\/example\/project\/(?:pulls\/42|releases|(?:issues\/42|releases\/17)\/assets(?:\/77)?)$/.test(url.pathname)
    || url.pathname === '/attachments/11111111-1111-4111-8111-111111111111') {
    const canaryReceived = req.headers.authorization === 'token CANARY-gitea-token'
    requests.push({ method: req.method, path: url.pathname, canaryReceived })
    if (!canaryReceived) { res.writeHead(401); res.end('{}'); return }
    if (req.method === 'POST') {
      void new Request('https://localhost/upload', { method: 'POST', headers: req.headers, body: req, duplex: 'half' }).formData().then(async form => {
        const file = form.get('attachment')
        const bytes = Buffer.from(await file.arrayBuffer())
        const asset = { id: 78, uuid: '22222222-2222-4222-8222-222222222222', name: file.name, size: bytes.length }
        giteaAssets.push(asset); mutations++
        requests.at(-1).uploadedBase64 = bytes.toString('base64')
        res.writeHead(201); res.end(JSON.stringify(asset))
      }).catch(() => { res.writeHead(400); res.end('{}') })
    } else if (url.pathname.startsWith('/attachments/')) { res.setHeader('content-type', 'application/octet-stream'); res.end(giteaBytes) }
    else res.end(JSON.stringify(url.pathname.endsWith('/pulls/42') ? { ...giteaIssue,
      head: { sha: 'a'.repeat(40), ref: 'synthetic' }, base: { sha: 'b'.repeat(40), ref: 'main' } }
      : url.pathname.endsWith('/releases') ? [{ id: 17, tag_name: 'releases/v1+build', target_commitish: 'main',
        name: 'Synthetic release', body: '', draft: false, prerelease: false }]
      : url.pathname.endsWith('/77') ? giteaAssets[0] : giteaAssets))
    return
  }
  if (['/api/v1/version', '/api/v1/user', '/api/v1/repos/example/project/issues/42'].includes(url.pathname)) {
    const identity = { 'token CANARY-gitea-lab': 'lab', 'token CANARY-gitea-production': 'production' }[req.headers.authorization]
    const canaryReceived = req.headers.authorization === 'token CANARY-gitea-token' || !!identity
    requests.push({ method: req.method, path: url.pathname, canaryReceived, ...(identity ? { identity } : {}) })
    if (!canaryReceived) { res.writeHead(401); res.end('{}'); return }
    if (req.method === 'PATCH' && url.pathname.endsWith('/issues/42')) {
      let body = ''
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        Object.assign(giteaIssue, JSON.parse(body)); mutations++
        if (giteaDropWrite) { giteaDropWrite = false; req.socket.destroy(); return }
        res.end(JSON.stringify(giteaIssue))
      })
    } else if (req.method === 'GET') res.end(JSON.stringify(url.pathname === '/api/v1/version' ? { version: '1.23.4' }
      : url.pathname === '/api/v1/user' ? { id: 1, login: 'synthetic-reader' } : giteaIssue))
    else { res.writeHead(405); res.end('{}') }
    return
  }
  if (url.pathname === '/__github/device') {
    githubDeviceScenario = url.searchParams.get('scenario') ?? 'success'
    githubDevicePolls = 0
    res.end('{}')
    return
  }
  if (['/login/device/code', '/login/oauth/access_token'].includes(url.pathname)) {
    let body = ''
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      const fields = new URLSearchParams(body)
      const valid = req.method === 'POST' && fields.get('client_id') === '178c6fc778ccc68e1d6a'
      requests.push({ method: req.method, path: url.pathname, validClient: valid,
        ...(url.pathname === '/login/device/code' ? { scope: fields.get('scope') }
          : { validGrant: fields.get('grant_type') === 'urn:ietf:params:oauth:grant-type:device_code' }) })
      if (!valid) { res.writeHead(400); res.end('{}'); return }
      if (githubDeviceScenario === 'disabled') { res.end(JSON.stringify({ error: 'device_flow_disabled' })); return }
      if (url.pathname === '/login/device/code') {
        res.end(JSON.stringify({ device_code: 'CANARY-device-code', user_code: 'ABCD-EFGH',
          verification_uri: `https://${req.headers.host}/login/device`, expires_in: 900, interval: 5 }))
        return
      }
      if (fields.get('device_code') !== 'CANARY-device-code') { res.writeHead(400); res.end('{}'); return }
      githubDevicePolls++
      const error = githubDeviceScenario === 'denied' ? 'access_denied' : githubDeviceScenario === 'expired' ? 'expired_token'
        : githubDevicePolls === 1 ? 'authorization_pending' : githubDevicePolls === 2 ? 'slow_down' : undefined
      res.end(JSON.stringify(error ? { error } : { access_token: 'gho_CANARY-device-token', token_type: 'bearer',
        scope: 'repo,read:org,gist,workflow,project', ...(githubDeviceScenario === 'expiring' ? { expires_in: 3600 } : {}) }))
    })
    return
  }
  if (url.pathname === '/api/v3/user' && req.headers.authorization === 'Bearer gho_CANARY-device-token') {
    requests.push({ method: req.method, path: url.pathname, canaryReceived: true })
    res.end(JSON.stringify({ login: 'synthetic-machine' }))
    return
  }
  if (/^\/(?:api\/v3\/)?app\/installations\/[0-9]+\/access_tokens$/.test(url.pathname)) {
    const jwt = String(req.headers.authorization ?? '').replace(/^Bearer /, '').split('.')
    let valid = false
    try {
      const claims = JSON.parse(Buffer.from(jwt[1], 'base64url').toString())
      valid = verify('RSA-SHA256', Buffer.from(jwt.slice(0, 2).join('.')), githubAppPublicKey, Buffer.from(jwt[2], 'base64url'))
        && claims.iss === '123' && claims.iat <= Date.now() / 1000 && claims.exp > Date.now() / 1000
    } catch {}
    let body = ''
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      requests.push({ method: req.method, path: url.pathname, signed: valid, narrowing: JSON.parse(body || '{}') })
      if (!valid || req.method !== 'POST') { res.writeHead(401); res.end('{}'); return }
      res.writeHead(201)
      res.end(JSON.stringify({ token: 'CANARY-github-installation', expires_at: new Date(Date.now() + 3_600_000).toISOString() }))
    })
    return
  }
  if (url.pathname === '/__evidence') {
    res.end(JSON.stringify({ requests, mutations }))
    return
  }
  if (url.pathname === '/__ado/reset' && req.method === 'POST') {
    resetState()
    res.end('{}')
    return
  }
  if (url.pathname === '/__awx/basic-auth' && req.method === 'POST') {
    basicAuthEnabled = url.searchParams.get('enabled') !== 'false'
    res.end('{}')
    return
  }
  if (url.pathname === '/__awx/configuration-permission' && req.method === 'POST') {
    awxConfigurationAllowed = url.searchParams.get('enabled') !== 'false'
    res.end('{}')
    return
  }
  if (url.pathname === '/__awx/write-outcome' && req.method === 'POST') {
    awxDropWrite = url.searchParams.get('drop') === 'true'
    res.end('{}')
    return
  }
  if (url.pathname === '/__awx/token-response' && req.method === 'POST') {
    awxTokenResponse = url.searchParams.get('mode') ?? 'valid'
    res.end('{}'); return
  }
  if (url.pathname === '/__awx/hold-token' && req.method === 'POST') {
    awxHoldToken = url.searchParams.get('enabled') === 'true'
    if (!awxHoldToken) { awxTokenRelease?.(); awxTokenRelease = undefined }
    res.end('{}'); return
  }
  if (url.pathname === '/__awx/stdout-padding' && req.method === 'POST') {
    awxStdoutPadding = Number(url.searchParams.get('bytes') ?? 0)
    res.end('{}'); return
  }
  if (url.pathname === '/__awx/stdout-response' && req.method === 'POST') {
    awxStdoutStatus = Number(url.searchParams.get('status'))
    awxStdoutText = url.searchParams.get('text') ?? undefined
    res.end('{}'); return
  }
  if (url.pathname === '/__awx/bulk-delete-response' && req.method === 'POST') {
    awxBulkDeleteResponse = url.searchParams.get('mode') ?? 'valid'
    res.end('{}'); return
  }
  if (req.headers.host === 'hybrid-analysis.com') {
    hybridResponse(req, res, url, requests, resources, () => { mutations++ })
    return
  }
  if (req.headers.host === 'example.pm.beyondtrustcloud.com') {
    beyondtrustResponse(req, res, url, requests, () => { mutations++ })
    return
  }
  if (/^cloudinfra-gw(?:[.-][a-z]+)?\.portal\.checkpoint\.com$/.test(req.headers.host ?? '')) {
    checkpointResponse(req, res, url, requests, () => { mutations++ })
    return
  }
  if (req.headers.host === 'cloud.tenable.com') {
    const canaryReceived = req.headers['x-apikeys'] === 'accessKey=CANARY-tenable-access; secretKey=CANARY-tenable-secret'
    requests.push({ method: req.method, path: url.pathname, canaryReceived })
    if (!canaryReceived) { res.writeHead(401); res.end(JSON.stringify({ message: 'Invalid API keys' })); return }
    if (req.method === 'POST' && url.pathname === '/tags/categories') {
      mutations++
      res.end(JSON.stringify({ uuid: '11111111-1111-4111-8111-111111111111', name: 'Synthetic category', reserved: false }))
      return
    }
    if (req.method === 'GET' && url.pathname === '/tags/categories') {
      res.end(JSON.stringify({ categories: [], pagination: { total: 0, offset: Number(url.searchParams.get('offset') ?? 0), limit: Number(url.searchParams.get('limit') ?? 100) } })); return
    }
    if (req.method === 'POST' && url.pathname === '/api/v1/t1/inventory/export/assets') {
      mutations++
      res.end(JSON.stringify({ export_id: '22222222-2222-4222-8222-222222222222' }))
      return
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/t1/exposure-view/cards') {
      const cards = Array.from({ length: 25 }, (_, index) => ({
        id: `11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
        name: `Synthetic ${index === 0 ? 'exposure' : 'continuation'} ${index}`.padEnd(100, 'x'),
        ces_score: { score: 42 },
      }))
      const offset = Number(url.searchParams.get('offset') ?? 0)
      res.end(JSON.stringify({ data: cards.slice(offset, offset + 25), pagination: { total: cards.length } }))
      return
    }
    if (req.method === 'GET' && url.pathname === '/api/v1/t1/tags/properties') {
      res.end(JSON.stringify({ data: [] })); return
    }
    res.writeHead(404); res.end(JSON.stringify({ message: 'Unknown synthetic route' })); return
  }
  if (url.pathname === '/api/v2/tokens/' && req.method === 'POST') {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      let parsed = null
      try { parsed = JSON.parse(body) } catch { parsed = null }
      const recorded = { method: 'POST', path: url.pathname, auth: authorizationScheme(req.headers.authorization),
        accept: req.headers.accept ?? null, contentType: req.headers['content-type'] ?? null }
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) recorded.body = parsed
      requests.push(recorded)
      const expectedBody = recorded.body?.description === 'awx-axi' && recorded.body?.scope === 'write' && Object.keys(recorded.body).length === 2
      const expectedAuthorization = `Basic ${Buffer.from('synthetic-awx:CANARY-awx-password').toString('base64')}`
      if (!basicAuthEnabled) {
        res.writeHead(401, { 'WWW-Authenticate': 'Bearer realm=api authorization_url=/api/o/authorize/' })
        res.end(JSON.stringify({ detail: `Authentication credentials were not provided. ${basicPassword(req.headers.authorization)}` }))
        return
      }
      if (req.headers.authorization !== expectedAuthorization || !expectedBody) {
        res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="api"' })
        res.end(JSON.stringify({ detail: 'Invalid username/password.' }))
        return
      }
      res.writeHead(201)
      awxTokens.set(7, 'CANARY-awx-minted-token')
      res.end(JSON.stringify({ id: 7, token: 'CANARY-awx-minted-token', scope: 'write', description: 'awx-axi' }))
    })
    return
  }
  if (url.pathname.startsWith('/api/v2/')) {
    const authorization = req.headers.authorization
    const canaryReceived = authorization === 'Bearer CANARY-awx-token' || [...awxTokens.values()].some(token => authorization === `Bearer ${token}`)
    const recorded = { method: req.method, path: url.pathname, auth: authorizationScheme(authorization), canaryReceived }
    requests.push(recorded)
    if (!canaryReceived) { res.writeHead(401); res.end(JSON.stringify({ detail: 'Invalid token' })); return }
    const configurationPath = /^\/api\/v2\/(?:inventories|hosts|groups|inventory_sources|inventory_updates|job_templates|workflow_job_templates|workflow_job_template_nodes|projects|project_updates|schedules|execution_environments|credentials|users|teams|roles|organizations|tokens|notification_templates|bulk)\//.test(url.pathname)
    if (req.method === 'GET' && url.pathname === '/api/v2/job_templates/7/' && !resources.has(url.pathname)) {
      res.end(JSON.stringify({ id: 7, name: 'Synthetic promptable template', ask_inventory_on_launch: true,
        ask_limit_on_launch: true, ask_variables_on_launch: true, ask_tags_on_launch: true, ask_skip_tags_on_launch: true })); return
    }
    if (req.method === 'GET' && url.pathname === '/api/v2/credential_types/') {
      const rows = url.searchParams.has('name') && url.searchParams.get('name') !== 'Machine' ? [] : [{ id: 7, name: 'Machine', kind: 'ssh' }]
      res.end(JSON.stringify({ count: rows.length, next: null, results: rows })); return
    }
    if (req.method === 'GET' && url.pathname === '/api/v2/constructed_inventories/71/') {
      res.end(JSON.stringify({ id: 71, name: 'Synthetic constructed inventory', source: 'constructed',
        variables: 'mode: synthetic\npassword: CANARY-constructed-variable\n',
        source_vars: '{"region":"synthetic","token":"CANARY-constructed-source"}' })); return
    }
    if (req.method === 'GET' && url.pathname === '/api/v2/job_templates/43/launch/') {
      res.end(JSON.stringify({ passwords_needed_to_start: ['ssh_password'] })); return
    }
    if (req.method === 'DELETE' && /^\/api\/v2\/(inventories|inventory_sources|tokens|hosts|groups|job_templates|workflow_job_templates|workflow_job_template_nodes|projects|schedules|execution_environments|credentials|users|teams|organizations|notification_templates)\/\d+\/$/.test(url.pathname)) {
      if (!awxConfigurationAllowed) { res.writeHead(403); res.end(JSON.stringify({ detail: 'You do not have permission to perform this action.' })); return }
      mutations++
      resources.delete(url.pathname)
      awxDeleted.add(url.pathname)
      if (awxDropWrite) { req.socket.destroy(); return }
      if (url.pathname.startsWith('/api/v2/tokens/')) awxTokens.delete(Number(url.pathname.split('/')[4]))
      res.writeHead(204); res.end(); return
    }
    if ((configurationPath || url.pathname === '/api/v2/ad_hoc_commands/') && ['POST', 'PATCH'].includes(req.method)) {
      let body = ''
      req.setEncoding('utf8')
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        const payload = JSON.parse(body || '{}')
        recorded.body = payload
        if (configurationPath && !awxConfigurationAllowed) { res.writeHead(403); res.end(JSON.stringify({ detail: 'You do not have permission to perform this action.' })); return }
        if (url.pathname === '/api/v2/bulk/host_create/') {
          const names = (payload.hosts ?? []).map(host => host.name)
          const existing = [...resources.entries()].filter(([path]) => /^\/api\/v2\/hosts\/\d+\/$/.test(path)).map(([, host]) => host)
          if (!names.length || names.some(name => typeof name !== 'string' || !name) || new Set(names).size !== names.length
            || existing.some(host => host.inventory === payload.inventory && names.includes(host.name))) {
            res.writeHead(400); res.end(JSON.stringify({ hosts: ['Host names must be unique and present.'] })); return
          }
          if (payload.hosts.some(host => host.variables !== undefined && typeof host.variables !== 'string')) {
            res.writeHead(400); res.end(JSON.stringify({ hosts: ['Variables must be text.'] })); return
          }
          mutations++
          const created = names.map((name, index) => {
            let id = 42
            while (resources.has(`/api/v2/hosts/${id}/`)) id++
            const host = { ...payload.hosts[index], id, inventory: payload.inventory }
            resources.set(`/api/v2/hosts/${id}/`, host)
            return host
          })
          if (awxDropWrite) { req.socket.destroy(); return }
          res.writeHead(201); res.end(JSON.stringify({ inventory: payload.inventory, hosts: created })); return
        }
        if (url.pathname === '/api/v2/bulk/host_delete/') {
          const ids = payload.hosts ?? []
          const missing = ids.filter(id => !resources.has(`/api/v2/hosts/${id}/`))
          if (!ids.length || missing.length || new Set(ids).size !== ids.length) {
            res.writeHead(400); res.end(JSON.stringify({ hosts: Object.fromEntries(missing.map(id => [id, 'Hosts do not exist or you lack permission to delete it'])) })); return
          }
          mutations++
          const hosts = Object.fromEntries(ids.map(id => {
            const host = resources.get(`/api/v2/hosts/${id}/`)
            resources.delete(`/api/v2/hosts/${id}/`)
            return [id, `The host ${host.name} was deleted`]
          }))
          if (awxDropWrite) { req.socket.destroy(); return }
          if (awxBulkDeleteResponse === 'no-content') { res.writeHead(204); res.end(); return }
          if (awxBulkDeleteResponse === 'missing') { res.writeHead(201); res.end('{}'); return }
          if (awxBulkDeleteResponse === 'null') { res.writeHead(201); res.end(JSON.stringify({ hosts: null })); return }
          if (awxBulkDeleteResponse === 'array') { res.writeHead(201); res.end(JSON.stringify({ hosts: Object.values(hosts) })); return }
          if (awxBulkDeleteResponse === 'empty') { res.writeHead(201); res.end(JSON.stringify({ hosts: {} })); return }
          if (awxBulkDeleteResponse === 'mixed') hosts[ids.at(-1)] = 'Hosts do not exist or you lack permission to delete it'
          if (awxBulkDeleteResponse === 'invalid-message') hosts[ids.at(-1)] = null
          res.writeHead(201); res.end(JSON.stringify({ hosts })); return
        }
        if (/^\/api\/v2\/users\/\d+\/personal_tokens\/$/.test(url.pathname)) {
          mutations++
          const id = Math.max(7, ...awxTokens.keys()) + 1
          const token = `CANARY-awx-created-token-${id}`
          awxTokens.set(id, token)
          if (awxDropWrite) { req.socket.destroy(); return }
          const respond = () => {
            res.writeHead(201)
            res.end(JSON.stringify({ ...(awxTokenResponse === 'missing-id' ? {} : { id }),
              ...(awxTokenResponse === 'missing-token' ? {} : { token }), scope: payload.scope ?? 'write', description: token }))
          }
          if (awxHoldToken) { awxTokenRelease = respond; notifyHeldRequest() } else respond()
          return
        }
        if ((url.pathname.startsWith('/api/v2/credentials/') || /^\/api\/v2\/teams\/\d+\/credentials\/$/.test(url.pathname))
          && payload.credential_type !== undefined && payload.credential_type !== 7) {
          res.writeHead(400); res.end(JSON.stringify({ credential_type: ['Invalid pk - object does not exist.'] })); return
        }
        mutations++
        const association = /^\/api\/v2\/(?:groups\/\d+\/(hosts|children)|(?:projects|inventory_sources|job_templates|workflow_job_templates|workflow_job_template_nodes|schedules)\/\d+\/(credentials|labels|instance_groups|notification_templates_(?:started|success|error|approvals)|(?:success|failure|always)_nodes)|organizations\/\d+\/(users|admins|teams|galaxy_credentials|instance_groups|execution_environments|notification_templates(?:_(?:started|success|error))?)|teams\/\d+\/users|roles\/\d+\/(users|teams))\/$/.exec(url.pathname)
        if (association) {
          const members = awxAssociations.get(url.pathname) ?? new Set()
          if (payload.disassociate) members.delete(payload.id)
          else members.add(payload.id)
          awxAssociations.set(url.pathname, members)
          const edge = /^(.*\/workflow_job_template_nodes\/\d+\/)((?:success|failure|always)_nodes)\/$/.exec(url.pathname)
          if (edge && resources.has(edge[1])) resources.get(edge[1])[edge[2]] = [...members]
          if (awxDropWrite) { req.socket.destroy(); return }
          res.writeHead(204); res.end(); return
        }
        const sync = /^\/api\/v2\/(inventory_sources|projects)\/(\d+)\/update\/$/.exec(url.pathname)
        if (sync) {
          const updates = sync[1] === 'projects' ? 'project_updates' : 'inventory_updates'
          const history = `/api/v2/${sync[1]}/${sync[2]}/${updates}/`
          const update = { id: 42, name: sync[1] === 'projects' ? 'Synthetic project update' : 'Synthetic inventory update',
            type: sync[1] === 'projects' ? 'project_update' : 'inventory_update', status: 'successful', failed: false }
          resources.set(`${history}42/`, update)
          resources.set(`/api/v2/${updates}/42/`, update)
          if (awxDropWrite) { req.socket.destroy(); return }
          res.writeHead(202); res.end(JSON.stringify(update)); return
        }
        const groupInventory = /^\/api\/v2\/inventories\/(\d+)\/groups\/$/.exec(url.pathname)
        const workflowNode = /^\/api\/v2\/workflow_job_templates\/(\d+)\/workflow_nodes\/$/.exec(url.pathname)
        const approval = /^\/api\/v2\/workflow_job_template_nodes\/(\d+)\/create_approval_template\/$/.exec(url.pathname)
        if (approval) {
          const node = resources.get(`/api/v2/workflow_job_template_nodes/${approval[1]}/`)
          if (node) Object.assign(node, { unified_job_template: 70, summary_fields: { unified_job_template: {
            id: 70, unified_job_type: 'workflow_approval_template', ...payload,
          } } })
          res.writeHead(201); res.end(JSON.stringify({ id: 70, ...payload })); return
        }
        const resourceCopy = /^\/api\/v2\/(credentials|job_templates|workflow_job_templates|projects|execution_environments|notification_templates)\/(\d+)\/copy\/$/.exec(url.pathname)
        const teamCredential = /^\/api\/v2\/teams\/(\d+)\/credentials\/$/.exec(url.pathname)
        const collection = groupInventory ? '/api/v2/groups/' : workflowNode ? '/api/v2/workflow_job_template_nodes/'
          : resourceCopy ? `/api/v2/${resourceCopy[1]}/` : teamCredential ? '/api/v2/credentials/' : url.pathname
        let id = 42
        if (req.method === 'POST') while (resources.has(`${collection}${id}/`)) id++
        const path = req.method === 'PATCH' ? url.pathname : `${collection}${id}/`
        const original = resourceCopy ? resources.get(`/api/v2/${resourceCopy[1]}/${resourceCopy[2]}/`) : undefined
        const resource = { ...original, id, ...(groupInventory ? { inventory: Number(groupInventory[1]) } : {}),
          // Fixed controller timing fixture; the fake never runs a scheduler or jobs.
          ...(req.method === 'POST' && collection === '/api/v2/schedules/' ? {
            timezone: 'UTC', dtstart: '2027-01-01T00:00:00Z', dtend: null, next_run: '2027-01-02T00:00:00Z',
          } : {}),
          ...(workflowNode ? { workflow_job_template: Number(workflowNode[1]), success_nodes: [], failure_nodes: [], always_nodes: [] } : {}),
          ...resources.get(path), ...payload }
        if (path.startsWith('/api/v2/projects/') && payload.scm_url !== undefined) {
          const eventId = [...resources.keys()].filter(key => key.startsWith('/api/v2/activity_stream/')).length + 1
          const changes = { scm_url: [resources.get(path)?.scm_url ?? '', payload.scm_url], name: resource.name }
          resources.set(`/api/v2/activity_stream/${eventId}/`, { id: eventId,
            operation: req.method === 'PATCH' ? 'update' : 'create', object_type: 'project', object1: String(resource.id),
            changes: req.method === 'PATCH' ? changes : JSON.stringify(changes) })
        }
        resources.set(path, resource)
        awxDeleted.delete(path)
        if (awxDropWrite) { req.socket.destroy(); return }
        res.writeHead(req.method === 'PATCH' ? 200 : 201)
        res.end(JSON.stringify(resource))
      })
      return
    }
    if (req.method !== 'GET') {
      mutations++
      if (url.pathname === '/api/v2/jobs/42/cancel/') { res.writeHead(202); res.end('{}'); return }
      res.writeHead(400); res.end('{}'); return
    }
    if (url.pathname === '/api/v2/jobs/42/cancel/') { res.end(JSON.stringify({ can_cancel: true })); return }
    if (url.pathname === '/api/v2/me/') { res.end(JSON.stringify({ results: [{ username: 'synthetic-reader' }] })); return }
    if (url.pathname === '/api/v2/jobs/42/') {
      res.end(JSON.stringify({ id: 42, name: 'Synthetic AWX job', status: 'running', type: 'job' })); return
    }
    if (url.pathname === '/api/v2/unified_jobs/' || url.pathname === '/api/v2/jobs/') {
      if (url.pathname === '/api/v2/unified_jobs/' && url.searchParams.has('id') && resources.has(`/api/v2/project_updates/${url.searchParams.get('id')}/`)) {
        res.end(JSON.stringify({ count: 1, next: null, results: [resources.get(`/api/v2/project_updates/${url.searchParams.get('id')}/`)] })); return
      }
      res.end(JSON.stringify({ count: 1, next: null, results: [{ id: 42, name: 'Synthetic AWX job', status: 'running', type: 'job' }] })); return
    }
    if (url.pathname === '/api/v2/jobs/42/job_events/') {
      res.end(JSON.stringify({ count: 1, next: null, results: [{ id: 5, event: 'runner_on_failed', host_name: 'synthetic-host', task: 'Synthetic task', failed: true, changed: false }] })); return
    }
    if (/^\/api\/v2\/(jobs|workflow_jobs|project_updates|inventory_updates|ad_hoc_commands|system_jobs)\/42\/stdout\/$/.test(url.pathname)) {
      const project = resources.get('/api/v2/projects/42/')
      const lines = ['Fetching repository', `fatal: unable to access '${project?.scm_url}'`,
        'Documentation: https://docs.example/help?section=git#retry', 'Fetch failed']
      if (url.searchParams.get('format') === 'txt_download') {
        if (!['text/plain', '*/*', 'text/*'].includes(req.headers.accept)) {
          res.writeHead(406); res.end(JSON.stringify({ detail: 'Could not satisfy the request Accept header.' })); return
        }
        if (awxStdoutStatus !== 200) {
          res.writeHead(awxStdoutStatus); res.end(JSON.stringify({ detail: 'Synthetic stdout download refused.' })); return
        }
        res.setHeader('content-type', 'text/plain')
        res.end(awxStdoutText ?? lines.join('\n') + '\nAuthorization: Bearer CANARY-awx-token\n' + 'x'.repeat(awxStdoutPadding)); return
      }
      const start = url.searchParams.has('tail') ? Math.max(0, lines.length - Number(url.searchParams.get('tail')))
        : Number(url.searchParams.get('start_line') ?? 0)
      const end = Math.min(lines.length, Number(url.searchParams.get('end_line') ?? lines.length))
      res.end(JSON.stringify({ content: lines.slice(start, end).join('\n') + '\n', range: { start, end, absolute_end: lines.length } })); return
    }
    if ((configurationPath || url.pathname.startsWith('/api/v2/activity_stream/')) && req.method === 'GET') {
      const securityMembers = /^\/api\/v2\/(?:teams|roles)\/\d+\/(users|teams)\/$/.exec(url.pathname)
      if (securityMembers) {
        const rows = [...resources.entries()].filter(([path, value]) => new RegExp(`^/api/v2/${securityMembers[1]}/\\d+/$`).test(path)
          && awxAssociations.get(url.pathname)?.has(value.id)).map(([, value]) => value)
        res.end(JSON.stringify({ count: rows.length, next: null, results: rows })); return
      }
      const workflowNodes = /^\/api\/v2\/workflow_job_templates\/(\d+)\/workflow_nodes\/$/.exec(url.pathname)
      const nodeMembers = /^\/api\/v2\/workflow_job_template_nodes\/\d+\/(credentials|(?:success|failure|always)_nodes)\/$/.exec(url.pathname)
      if (workflowNodes || nodeMembers) {
        const collection = nodeMembers?.[1] === 'credentials' ? 'credentials' : 'workflow_job_template_nodes'
        const rows = [...resources.entries()].filter(([path, value]) => new RegExp(`^/api/v2/${collection}/\\d+/$`).test(path)
          && (workflowNodes ? value.workflow_job_template === Number(workflowNodes[1]) : awxAssociations.get(url.pathname)?.has(value.id)))
          .map(([, value]) => value)
        res.end(JSON.stringify({ count: rows.length, next: null, results: rows })); return
      }
      const variables = /^\/api\/v2\/(hosts|groups)\/(\d+)\/variable_data\/$/.exec(url.pathname)
      if (variables) {
        res.end(JSON.stringify(parse(resources.get(`/api/v2/${variables[1]}/${variables[2]}/`)?.variables ?? '{}') ?? {})); return
      }
      const members = /^\/api\/v2\/(?:groups\/\d+\/(hosts|children)|hosts\/(\d+)\/groups|inventories\/(\d+)\/(hosts|groups|inventory_sources))\/$/.exec(url.pathname)
      if (members) {
        const collection = members[1] === 'children' || members[2] ? 'groups' : members[1] ?? members[4]
        const rows = [...resources.entries()].filter(([path, value]) => {
          if (!new RegExp(`^/api/v2/${collection}/\\d+/$`).test(path)) return false
          if (members[3]) return value.inventory === Number(members[3])
          if (members[2]) return awxAssociations.get(`/api/v2/groups/${value.id}/hosts/`)?.has(Number(members[2]))
          return awxAssociations.get(url.pathname)?.has(value.id)
        }).map(([, value]) => value)
        res.end(JSON.stringify({ count: rows.length, next: null, results: rows })); return
      }
      if (/^\/api\/v2\/hosts\/\d+\/ansible_facts\/$/.test(url.pathname)) { res.end('{}'); return }
      if (awxDeleted.has(url.pathname)) { res.writeHead(404); res.end(JSON.stringify({ detail: 'Not found.' })); return }
      if (/\/\d+\/$/.test(url.pathname)) res.end(JSON.stringify(resources.get(url.pathname) ?? { id: 42, name: 'Synthetic resource' }))
      else {
        const rows = [...resources.entries()].filter(([path]) => path.startsWith(url.pathname) && /^\d+\/$/.test(path.slice(url.pathname.length)))
          .map(([, value]) => value).filter(value => (!url.searchParams.has('name') || value.name === url.searchParams.get('name'))
            && (!url.searchParams.has('username') || value.username === url.searchParams.get('username'))
            && (!url.searchParams.has('inventory') || value.inventory === Number(url.searchParams.get('inventory'))))
        res.end(JSON.stringify({ count: rows.length, next: null, results: rows }))
      }
      return
    }
    res.end(JSON.stringify({ count: 0, next: null, results: [] }))
    return
  }
  if (req.headers.host === 'artifacts.dev.azure.com') {
    requests.push({ method: req.method, host: req.headers.host, path: url.pathname })
    res.setHeader('content-type', 'application/zip')
    res.end(adoArtifactZip)
    return
  }
  if (['dev.azure.com', 'vsrm.dev.azure.com', 'vssps.dev.azure.com', 'almsearch.dev.azure.com'].includes(req.headers.host)) {
    const authorization = req.headers.authorization ?? ''
    const recorded = { method: req.method, host: req.headers.host, path: url.pathname, query: Object.fromEntries(url.searchParams),
      auth: authorization.startsWith('Basic ') ? 'Basic' : authorization.startsWith('Bearer ') ? 'Bearer' : 'none',
      canaryReceived: authorization === `Basic ${Buffer.from(':CANARY-ado-pat').toString('base64')}`
        || authorization === 'Bearer CANARY-AZURE-ACCESS-TOKEN' }
    requests.push(recorded)
    const workItem = resources.get('ado-work-item') ?? { id: 42, rev: 2, fields: { 'System.Title': 'Synthetic work item', 'System.State': 'Active',
      'System.WorkItemType': 'Task', 'System.Tags': 'synthetic', 'System.Description': 'Synthetic description',
      'System.AssignedTo': { id: 'synthetic-user', displayName: 'Synthetic User' } },
      relations: [{ rel: 'System.LinkTypes.Hierarchy-Reverse', url: 'https://dev.azure.com/synthetic-org/_apis/wit/workItems/41' }] }
    const pr = resources.get('ado-pr') ?? { pullRequestId: 42, title: 'Synthetic PR', description: 'Synthetic description', status: 'active',
      repository: { id: 'synthetic-repo', name: 'Synthetic Repo', project: { id: 'synthetic-project' } },
      lastMergeSourceCommit: { commitId: 'a'.repeat(40) }, sourceRefName: 'refs/heads/feature', targetRefName: 'refs/heads/main',
      reviewers: [{ id: '11111111-1111-1111-1111-111111111111', displayName: 'Synthetic Reviewer', vote: 0 }], autoCompleteSetBy: null }
    const thread = resources.get('ado-thread') ?? { id: 5, status: 'fixed',
      comments: [{ id: 1, content: 'Synthetic discussion', commentType: 'text' }] }
    const refs = resources.get('ado-refs') ?? [{ name: 'refs/heads/main', objectId: 'a'.repeat(40) },
      { name: 'refs/heads/feature-existing', objectId: 'b'.repeat(40) }]
    const comments = resources.get('ado-comments') ?? []
    const apiPath = url.pathname.slice(url.pathname.indexOf('/_apis/'))
    const git = '/_apis/git/repositories/Synthetic%20Repo'
    resources.set('ado-work-item', workItem)
    resources.set('ado-pr', pr)
    resources.set('ado-thread', thread)
    resources.set('ado-refs', refs)
    resources.set('ado-comments', comments)
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      if (body) recorded.body = JSON.parse(body)
      if (apiPath === '/_apis/synthetic-pages' && req.method === 'GET') {
        const token = url.searchParams.get('continuationToken')
        if (!token) res.setHeader('x-ms-continuationtoken', 'next-page')
        res.end(JSON.stringify({ value: [{ id: token ? 'second' : 'first' }] }))
      } else if (apiPath === '/_apis/wiki/wikis' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ id: 'synthetic-wiki', name: 'Synthetic.wiki', type: 'projectWiki' }] }))
      } else if (apiPath === '/_apis/wiki/wikis/Synthetic.wiki/pages' && ['GET', 'PUT'].includes(req.method)) {
        const path = url.searchParams.get('path')
        const key = `ado-wiki-${path}`
        const page = resources.get(key) ?? (path === '/Home' ? { id: 1, path, content: 'Original content' } : undefined)
        if (req.method === 'GET' && !page) {
          res.writeHead(404)
          res.end('{}')
        } else if (req.method === 'GET') {
          res.setHeader('ETag', '"synthetic-etag"')
          res.end(JSON.stringify(page))
        } else {
          recorded.ifMatch = req.headers['if-match'] ?? null
          if (page && recorded.ifMatch !== '"synthetic-etag"') {
            res.writeHead(412)
            res.end('{}')
          } else {
            mutations++
            const updated = { id: page?.id ?? 2, path, content: recorded.body.content }
            resources.set(key, updated)
            res.setHeader('ETag', '"synthetic-etag"')
            res.end(JSON.stringify(updated))
          }
        }
      } else if (url.pathname.endsWith('/_apis/projects') && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ id: 'synthetic-project', name: 'Synthetic Project', state: 'wellFormed' }], count: 1 }))
      } else if (url.pathname.endsWith('/_apis/connectionData') && req.method === 'GET') {
        res.end(JSON.stringify({ authenticatedUser: { id: 'synthetic-user', providerDisplayName: 'Synthetic User' } }))
      } else if (url.pathname.endsWith('/_apis/wit/wiql') && req.method === 'POST') {
        res.end(JSON.stringify({ workItems: [{ id: workItem.id }] }))
      } else if (url.pathname.endsWith('/_apis/wit/workitemsbatch') && req.method === 'POST') {
        res.end(JSON.stringify({ value: [workItem] }))
      } else if (apiPath === '/_apis/wit/workitems/$Task' && req.method === 'POST') {
        mutations++
        workItem.id = 43
        for (const patch of recorded.body) workItem.fields[patch.path.slice('/fields/'.length)] = patch.value
        res.end(JSON.stringify(workItem))
      } else if (apiPath === '/_apis/wit/workItems/42/comments' && ['GET', 'POST'].includes(req.method)) {
        if (req.method === 'POST') {
          mutations++
          const comment = { id: comments.length + 1, ...recorded.body }
          comments.push(comment)
          res.end(JSON.stringify(comment))
        } else res.end(JSON.stringify({ comments }))
      } else if (url.pathname.endsWith('/_apis/wit/workitems/42') && ['GET', 'PATCH'].includes(req.method)) {
        if (req.method === 'PATCH') {
          mutations++
          for (const patch of recorded.body) {
            if (patch.path.startsWith('/fields/')) workItem.fields[patch.path.slice('/fields/'.length)] = patch.value
            if (patch.path === '/relations/-') workItem.relations.push(patch.value)
          }
        }
        res.end(JSON.stringify(workItem))
      } else if (url.pathname.endsWith('/pullrequests/42/threads/5/comments') && req.method === 'POST') {
        mutations++
        const comment = { id: thread.comments.length + 1, ...recorded.body }
        thread.comments.push(comment)
        res.end(JSON.stringify(comment))
      } else if (apiPath === `${git}/pullrequests/42/threads/5` && ['GET', 'PATCH'].includes(req.method)) {
        if (req.method === 'PATCH') { mutations++; Object.assign(thread, recorded.body) }
        res.end(JSON.stringify(thread))
      } else if (url.pathname.endsWith('/pullrequests/42/threads') && ['GET', 'POST'].includes(req.method)) {
        if (req.method === 'POST') {
          mutations++
          Object.assign(thread, recorded.body)
          res.end(JSON.stringify(thread))
        } else res.end(JSON.stringify({ value: [thread] }))
      } else if (apiPath.startsWith(`${git}/pullrequests/42/reviewers/`) && ['PUT', 'DELETE'].includes(req.method)) {
        mutations++
        const id = apiPath.split('/').at(-1)
        pr.reviewers = pr.reviewers.filter(reviewer => reviewer.id !== id)
        const reviewer = { id, displayName: 'Synthetic added reviewer', ...recorded.body }
        if (req.method === 'PUT') pr.reviewers.push(reviewer)
        res.end(JSON.stringify(reviewer))
      } else if (apiPath === `${git}/pullrequests/42/reviewers` && req.method === 'GET') {
        res.end(JSON.stringify({ value: pr.reviewers }))
      } else if (apiPath === `${git}/pullrequests/42/statuses` && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ context: { name: 'Synthetic check' }, state: 'pending' }] }))
      } else if (apiPath === '/_apis/policy/evaluations' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [] }))
      } else if (apiPath === `${git}/pullrequests/42/iterations` && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ id: 1 }] }))
      } else if (apiPath === `${git}/pullrequests/42/iterations/1/changes` && req.method === 'GET') {
        res.end(JSON.stringify({ changeEntries: [{ item: { path: '/synthetic.txt' }, changeType: 'edit' }], count: 1 }))
      } else if ([`${git}/pullrequests`, '/_apis/git/pullrequests'].includes(apiPath) && ['GET', 'POST'].includes(req.method)) {
        if (req.method === 'POST') {
          mutations++
          pr.pullRequestId = 43
          Object.assign(pr, recorded.body)
          res.end(JSON.stringify(pr))
        } else res.end(JSON.stringify({ value: [pr], count: 1 }))
      } else if (url.pathname.endsWith('/pullrequests/42') && ['GET', 'PATCH'].includes(req.method)) {
        if (req.method === 'PATCH') {
          mutations++
          Object.assign(pr, recorded.body)
        }
        res.end(JSON.stringify(pr))
      } else if (apiPath === '/_apis/pipelines' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ id: 7, name: 'Synthetic pipeline' }] }))
      } else if (apiPath === '/_apis/pipelines/7/runs' && req.method === 'POST') {
        mutations++
        resources.set('ado-build', { id: 10, definition: { name: 'Synthetic pipeline' }, status: 'inProgress',
          sourceBranch: recorded.body.resources.repositories.self.refName })
        res.end(JSON.stringify({ id: 10, name: 'Synthetic queued run', state: 'inProgress' }))
      } else if (apiPath === '/_apis/build/builds' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [resources.get('ado-build') ??
          { id: 8, definition: { name: 'Synthetic pipeline' }, status: 'completed', result: 'succeeded' }] }))
      } else if (apiPath === '/_apis/build/builds/8' && req.method === 'GET') {
        res.end(JSON.stringify({ id: 8, definition: { name: 'Synthetic pipeline' }, status: 'completed', result: 'succeeded' }))
      } else if (apiPath === '/_apis/build/builds/8/timeline' && req.method === 'GET') {
        res.end(JSON.stringify({ records: [{ id: 'synthetic-job', name: 'Synthetic job', type: 'Job', state: 'completed', result: 'succeeded' }] }))
      } else if (apiPath === '/_apis/build/builds/8/logs' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ id: 1 }] }))
      } else if (apiPath === '/_apis/build/builds/8/logs/1' && req.method === 'GET') {
        res.end('Synthetic build log')
      } else if (apiPath === '/_apis/build/builds/8/artifacts' && req.method === 'GET') {
        const artifacts = { drop: adoArtifactZip, large: Buffer.alloc(adoLargeArtifactBytes, 0x41) }
        const name = url.searchParams.get('artifactName')
        const zip = url.searchParams.get('$format') === 'zip'
        const signedUrl = 'https://artifacts.dev.azure.com/synthetic-org/drop.zip?sig=CANARY-signed-artifact-url'
        if (name === null) {
          res.end(JSON.stringify({ count: 2, value: Object.entries(artifacts).map(([name, bytes], index) => ({ id: index + 1, name,
            resource: { type: 'Container', data: '#/1/' + name, url: `https://dev.azure.com/synthetic-org/_apis/resources/Containers/1?itemPath=${name}`,
              downloadUrl: `https://artifacts.dev.azure.com/synthetic-org/${name}.zip?sig=CANARY-signed-artifact-url`,
              properties: { artifactsize: String(bytes.length) } } })) }))
        } else if (zip && name === 'redirect') {
          res.writeHead(302, { location: signedUrl }).end()
        } else if (zip && name === 'descriptor') {
          res.end(JSON.stringify({ id: 3, name, resource: { type: 'PipelineArtifact', downloadUrl: signedUrl } }))
        } else if (zip && Object.hasOwn(artifacts, name)) {
          res.setHeader('content-type', 'application/zip')
          res.end(artifacts[name])
        } else {
          res.statusCode = 404
          res.end(JSON.stringify({ message: 'Synthetic artifact not found', typeKey: 'ArtifactNotFoundException' }))
        }
      } else if (apiPath === '/_apis/test/runs' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ id: 9, name: 'Synthetic tests', totalTests: 1, unanalyzedTests: 1 }] }))
      } else if (apiPath === '/_apis/test/Runs/9/results' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ testCaseTitle: 'Synthetic test case', outcome: 'Failed', errorMessage: 'Synthetic assertion failed' }] }))
      } else if (apiPath === '/_apis/git/repositories' && req.method === 'GET') {
        res.end(JSON.stringify({ value: [{ id: 'synthetic-repo', name: 'Synthetic Repo', defaultBranch: 'refs/heads/main' }] }))
      } else if (apiPath === `${git}/items` && req.method === 'GET') {
        res.end(JSON.stringify({ path: '/synthetic.txt', content: 'Synthetic file content' }))
      } else if (apiPath === `${git}/refs` && ['GET', 'POST'].includes(req.method)) {
        if (req.method === 'POST') {
          mutations++
          for (const ref of recorded.body) {
            const index = refs.findIndex(existing => existing.name === ref.name)
            if (index >= 0) refs.splice(index, 1)
            if (ref.newObjectId !== '0'.repeat(40)) refs.push({ name: ref.name, objectId: ref.newObjectId })
          }
          res.end(JSON.stringify({ value: recorded.body.map(ref => ({ ...ref, success: true })) }))
        } else res.end(JSON.stringify({ value: refs.filter(ref => ref.name.startsWith(`refs/${url.searchParams.get('filter') ?? ''}`)) }))
      } else if (url.pathname.endsWith('/_apis/redaction') && req.method === 'GET') {
        res.end(JSON.stringify(url.searchParams.get('form') === 'basic'
          ? { header: Buffer.from(':CANARY-ado-pat').toString('base64') }
          : { token: authorization.startsWith('Bearer ') ? 'CANARY-AZURE-ACCESS-TOKEN' : 'CANARY-ado-pat' }))
      } else {
        res.writeHead(404)
        res.end(JSON.stringify({ message: 'Unknown fake Azure DevOps route' }))
      }
    })
    return
  }
  if (req.headers.host === 'synthetic.azurecr.io' && ['/oauth2/exchange', '/oauth2/token'].includes(url.pathname)) {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      const values = new URLSearchParams(body)
      requests.push({ method: req.method, host: req.headers.host, path: url.pathname,
        canaryReceived: values.get('access_token') === 'CANARY-AZURE-ACCESS-TOKEN' || values.get('refresh_token') === 'CANARY-registry-refresh' })
      res.end(JSON.stringify(url.pathname === '/oauth2/exchange'
        ? { refresh_token: 'CANARY-registry-refresh' } : { access_token: 'CANARY-registry-access' }))
    })
    return
  }
  if (url.pathname === '/api/v2.5/oauth2/token' || (url.pathname === '/oauth2/token' && req.headers.authorization?.startsWith('Basic '))) {
    requests.push({ method: req.method, host: req.headers.host, path: url.pathname,
      canaryReceived: req.headers.authorization === `Basic ${Buffer.from('synthetic-vectra-id:CANARY-vectra-secret').toString('base64')}` })
    req.resume()
    res.end(JSON.stringify({ access_token: 'CANARY-vectra-minted', refresh_token: 'CANARY-vectra-refresh',
      token_type: 'bearer', expires_in: 3600 }))
    return
  }
  if (url.pathname === '/oauth2/token') {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      const values = new URLSearchParams(body)
      requests.push({ method: req.method, host: req.headers.host, path: url.pathname,
        canaryReceived: values.get('client_id') === 'CANARY-falcon-id' && values.get('client_secret') === 'CANARY-falcon-secret' })
      if (falconRedirect === 'token' || req.headers.host === 'redirect.crowdstrike.com') {
        res.writeHead(302, { location: 'https://localhost/falcon-redirect-destination' })
        res.end()
      } else res.end(JSON.stringify({ access_token: 'CANARY-falcon-token', token_type: 'bearer', expires_in: 3600 }))
    })
    return
  }
  const recorded = { method: req.method, host: req.headers.host, path: url.pathname,
    canaryReceived: /CANARY-/.test(req.headers.authorization ?? ''),
    ...(url.pathname === '/alerts/queries/alerts/v2' ? { offset: url.searchParams.get('offset'), limit: url.searchParams.get('limit') } : {}) }
  requests.push(recorded)
  if (/^\/humio\/api\/v1\/repositories\/[^/]+\/queryjobs(?:\/[^/]+)?$/.test(url.pathname)) {
    req.resume()
    if (req.method === 'POST') {
      req.on('end', () => {
        mutations++
        if (falconDropSearch) { falconDropSearch = false; req.socket.destroy(); return }
        res.end(JSON.stringify({ id: 'synthetic-search' }))
      })
    } else if (req.method === 'DELETE') { mutations++; res.writeHead(204); res.end() }
    else res.end(JSON.stringify({ done: true, events: [{ ComputerName: 'synthetic-host' }], metaData: { processedEvents: 1, eventCount: 1 } }))
  } else if (url.pathname.startsWith('/malquery/')) {
    req.resume()
    req.on('end', () => {
      if (req.method === 'POST') mutations++
      res.end(JSON.stringify({ meta: { reqid: '11111111-1111-4111-8111-111111111111', status: 'done', download_limit: 100, pagination: { total: 1 } },
        resources: [{ sha256: 'a'.repeat(64), family: 'synthetic-family', filetype: 'PE', filesize: 123 }] }))
    })
  } else if (url.pathname === '/identity-protection/combined/graphql/v1') {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      const { query, variables } = JSON.parse(body)
      recorded.query = query
      recorded.operation = typeof query === 'string' ? /^(?:query|mutation)\s+(\w+)/.exec(query)?.[1] : undefined
      recorded.document = typeof query === 'string' && /^mutation\b/.test(query) ? 'mutation'
        : typeof query === 'string' && /^query (?:IdentityAssessment|IdentityList|TrafficInspectionExclusions)\b/.test(query) ? 'query' : 'unsupported'
      if (recorded.document === 'mutation') {
        mutations++
        if (recorded.operation === 'RemoveTrafficInspectionExclusions' && /\{\s*removeFromTrafficInspectionExclusionList\s*\(/.test(query)) {
          const ips = variables?.input?.ipList
          if (!Array.isArray(ips)) { res.statusCode = 400; res.end(JSON.stringify({ errors: [{ message: 'Missing exclusion addresses' }] })); return }
          recorded.exclusionIps = ips
          for (const ip of ips) falconTrafficExclusions.delete(ip)
          res.end(JSON.stringify({ data: { removeFromTrafficInspectionExclusionList: { __typename: 'SyntheticPayload' } } }))
          return
        }
        res.end(JSON.stringify({ data: { synthetic: true } }))
        return
      }
      if (recorded.document !== 'query') { res.statusCode = 400; res.end(JSON.stringify({ errors: [{ message: 'Synthetic query refused' }] })); return }
      if (recorded.operation === 'TrafficInspectionExclusions' && /\{\s*trafficInspectionExclusionListStatus\s*\{/.test(query)) {
        res.end(JSON.stringify({ data: { trafficInspectionExclusionListStatus: [...falconTrafficExclusions]
          .map(ip => ({ ip, status: 'ACTIVE', protocol: null, port: null })) } }))
        return
      }
      res.end(JSON.stringify({ data: {
        securityAssessment: { overallScore: 42, overallScoreLevel: 'MEDIUM', assessmentFactors: [] },
        entities: { nodes: [{ entityId: 'a'.repeat(32), primaryDisplayName: 'Synthetic identity', type: 'USER',
          riskScore: 42, riskScoreSeverity: 'MEDIUM' }], pageInfo: { hasNextPage: false, endCursor: null } },
      } }))
    })
  } else if (url.pathname === '/identity-protection/entities/policy-rules/v1') {
    req.resume()
    req.on('end', () => { mutations++; res.end(JSON.stringify({ resources: [{ id: 'synthetic-rule-id' }] })) })
  } else if (url.pathname === '/real-time-response/queries/sessions/v1') {
    res.end(JSON.stringify({ resources: ['synthetic-rtr-session'], meta: { pagination: { total: 1, offset: 0 } } }))
  } else if (url.pathname === '/real-time-response/entities/sessions/GET/v1'
    || url.pathname === '/real-time-response-audit/combined/sessions/v1') {
    req.resume()
    res.end(JSON.stringify({ resources: [{ id: 'synthetic-rtr-session', hostname: 'SYNTHETIC-HOST',
      user_id: 'synthetic-operator', created_at: '2026-01-01T00:00:00Z' }], meta: { pagination: { total: 1, offset: 0 } } }))
  } else if (url.pathname === '/real-time-response/entities/sessions/v1') {
    req.resume()
    mutations++
    res.end(JSON.stringify({ resources: req.method === 'DELETE' ? [] : [{ session_id: 'synthetic-rtr-session' }] }))
  } else if (url.pathname === '/real-time-response/entities/command/v1') {
    req.resume()
    if (req.method === 'POST') mutations++
    if (req.method === 'GET' && falconHoldRtr) { notifyHeldRequest(); return }
    const sequence = Number(url.searchParams.get('sequence_id') ?? 0)
    const output = ['synthetic process list\n', 'synthetic remaining processes'][sequence] ?? ''
    res.end(JSON.stringify({ resources: [req.method === 'POST' ? { cloud_request_id: 'synthetic-rtr-command' }
      : { stdout: output, stderr: '', complete: true, sequence_id: sequence }] }))
  } else if (url.pathname === '/alerts/queries/alerts/v2') {
    if (url.searchParams.get('filter') === "hostname:'synthetic-malformed'") {
      res.end(JSON.stringify({ resources: { unexpected: 'CANARY-response-value' } }))
    } else if (falconRedirect === 'api' || req.headers.host === 'api-redirect.crowdstrike.com') {
      res.writeHead(302, { location: 'https://localhost/falcon-api-redirect-destination' })
      res.end()
    } else {
      const offset = Number(url.searchParams.get('offset') ?? 0)
      const ids = url.searchParams.get('filter') === "hostname:'synthetic-empty'" ? [] : ['synthetic-detection-1', 'synthetic-detection-2']
      const redaction = url.searchParams.get('filter') === "hostname:'synthetic-redaction'"
      res.end(JSON.stringify({ resources: redaction ? ['synthetic-redaction'] : ids.slice(offset, offset + Number(url.searchParams.get('limit') ?? 1)),
        meta: { pagination: { offset, total: ids.length } } }))
    }
  } else if (url.pathname === '/alerts/entities/alerts/v2' && req.method === 'POST') {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      const { composite_ids: ids } = JSON.parse(body)
      res.end(JSON.stringify({ resources: ids.map(id => ({ composite_id: id, severity_name: 'Low',
        tactic: 'Discovery', device: { hostname: id === 'synthetic-redaction' ? 'CANARY-falcon-token' : `host-${id}` } })) }))
    })
  } else if (url.pathname === '/redirect') {
    res.writeHead(302, { location: 'https://management.azure.com/redirect-destination' })
    res.end()
  } else if (url.pathname === '/cross-redirect') {
    res.writeHead(302, { location: 'https://graph.microsoft.com/cross-redirect-destination' })
    res.end()
  } else if (/^\/api\/v(2\.5|3\.4)\/detections\/42\/?$/.test(url.pathname)) {
    res.end(JSON.stringify({ id: 42, detection_type: 'synthetic', description:
      ['CANARY-vectra-token', 'CANARY-vectra-secret', 'CANARY-vectra-minted', 'CANARY-vectra-refresh'].join(' ') }))
  } else if (/^\/api\/v(2\.5|3\.4)\/detections\/43\/?$/.test(url.pathname)) {
    res.end(JSON.stringify({ id: 43, description: Buffer.from('CANARY-vectra-minted').toString('base64') }))
  } else if (url.pathname === '/api/v2.5/tagging/detection/44') {
    res.writeHead(403)
    res.end(JSON.stringify({ error: 'Synthetic permission denial' }))
  } else if (url.pathname === '/subscriptions/synthetic-subscription/resourceGroups/permission-denied') {
    res.writeHead(403)
    res.end(JSON.stringify({ error: { code: 'AuthorizationFailed', message: 'Synthetic permission denial' } }))
  } else if (url.pathname === '/providers/Microsoft.ResourceGraph/resources') {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      recorded.body = JSON.parse(body)
      res.end(JSON.stringify({ data: [{ name: 'synthetic-resource' }], totalRecords: 1, count: 1, resultTruncated: 'false' }))
    })
  } else if (req.headers.host === 'api.loganalytics.io' && /\/workspaces\/[^/]+\/query$/.test(url.pathname)) {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      recorded.body = JSON.parse(body)
      res.end(JSON.stringify({ tables: [{ name: 'PrimaryResult', columns: [{ name: 'synthetic', type: 'string' }], rows: [['metadata']] }] }))
    })
  } else if (url.pathname.includes('/alerts/runner-timeout-alert')) {
    const target = url.pathname.replace(/\/(?:resolve|dismiss|activate)$/, '')
    if (req.method === 'POST') {
      req.resume()
      req.on('end', () => {
        mutations++
        resources.set(target, { id: target, properties: { status: 'Resolved' } })
        notifyHeldRequest()
      })
    } else res.end(JSON.stringify(resources.get(target) ?? { id: target, properties: { status: 'Active' } }))
  } else if (url.pathname.endsWith('/providers/Microsoft.OperationalInsights/workspaces') && url.pathname.includes('44444444-4444-4444-8444-444444444444')) {
    res.end(JSON.stringify({ value: [{ name: 'synthetic workspace',
      id: '/subscriptions/44444444-4444-4444-8444-444444444444/resourceGroups/runner-timeout-recovery/providers/Microsoft.OperationalInsights/workspaces/synthetic workspace',
      properties: { customerId: '33333333-3333-4333-8333-333333333333' } }] }))
  } else if (url.pathname.includes('/resourceGroups/runner-timeout-recovery/') && url.pathname.includes('/providers/Microsoft.SecurityInsights/incidents')) {
    const incident = '/subscriptions/44444444-4444-4444-8444-444444444444/resourceGroups/runner-timeout-recovery/providers/Microsoft.OperationalInsights/workspaces/synthetic%20workspace/providers/Microsoft.SecurityInsights/incidents/11111111-1111-4111-8111-111111111111'
    const state = { id: decodeURI(incident), name: '11111111-1111-4111-8111-111111111111', properties: { incidentNumber: 17, status: 'Active' } }
    if (req.method === 'PUT') {
      let body = ''
      req.setEncoding('utf8')
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        mutations++
        recorded.body = JSON.parse(body)
        resources.set(url.pathname, { id: url.pathname, ...recorded.body })
        if (req.headers['x-artium-test-outcome'] === 'drop') req.socket.destroy()
        if (req.headers['x-artium-test-outcome'] === '504') {
          res.writeHead(504)
          res.end(JSON.stringify({ error: { code: 'GatewayTimeout' } }))
        }
        if (req.headers['x-artium-test-outcome'] === 'hold') notifyHeldRequest()
      })
    } else if (url.pathname.endsWith('/comments')) {
      res.end(JSON.stringify({ value: [...resources.values()].filter(resource => resource.id.startsWith(url.pathname + '/')) }))
    } else if (/\/comments\/[^/]+$/.test(url.pathname)) {
      if (resources.has(url.pathname)) res.end(JSON.stringify(resources.get(url.pathname)))
      else {
        res.writeHead(404)
        res.end(JSON.stringify({ error: { code: 'NotFound' } }))
      }
    } else res.end(JSON.stringify(url.pathname.endsWith('/incidents') ? { value: [resources.get(incident) ?? state] } : resources.get(url.pathname) ?? state))
  } else if (url.pathname.includes('/resourceGroups/runner-timeout-recovery/') && url.pathname.includes('/providers/Microsoft.Network/networkSecurityGroups/')) {
    if (req.method === 'PUT') {
      let body = ''
      req.setEncoding('utf8')
      req.on('data', chunk => { body += chunk })
      req.on('end', () => {
        mutations++
        resources.set(url.pathname, { id: url.pathname, ...JSON.parse(body) })
        notifyHeldRequest()
      })
    } else if (resources.has(url.pathname)) res.end(JSON.stringify(resources.get(url.pathname)))
    else if (url.pathname.includes('/securityRules/')) {
      res.writeHead(404)
      res.end(JSON.stringify({ error: { code: 'NotFound' } }))
    } else res.end(JSON.stringify({ id: url.pathname, properties: { securityRules: [] } }))
  } else if (url.pathname.includes('/resourceGroups/runner-timeout-') && (req.method === 'PATCH' || url.pathname.endsWith('/runner-timeout-read'))) {
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      if (req.method === 'PATCH') {
        mutations++
        const value = JSON.parse(body)
        resources.set(url.pathname, value.properties?.tags ? { properties: { tags: value.properties.tags } } : value)
      }
      notifyHeldRequest()
    })
  } else if (resources.has(url.pathname)) {
    res.end(JSON.stringify(resources.get(url.pathname)))
  } else if (url.pathname === '/subscriptions/synthetic-subscription/resourceGroups/single-write' && req.method === 'PATCH') {
    mutations++
    let body = ''
    req.setEncoding('utf8')
    req.on('data', chunk => { body += chunk })
    req.on('end', () => {
      recorded.body = JSON.parse(body)
      res.end(JSON.stringify({ tags: { synthetic: 'yes' } }))
    })
  } else if (url.pathname === '/subscriptions/synthetic-subscription/resourceGroups/timeout-write' && req.method === 'PATCH') {
    req.resume()
    req.on('end', () => {
      mutations++
      // A gateway timeout after the service applied the request leaves its outcome unknown.
      res.writeHead(504, { 'retry-after': '0' })
      res.end(JSON.stringify({ error: { code: 'GatewayTimeout', message: 'Mutation recorded before gateway timed out' } }))
    })
  } else if (req.method !== 'GET' && req.method !== 'HEAD') {
    mutations++
    if (url.pathname === '/api/v2.5/tagging/detection/45') req.socket.destroy()
    else if (url.pathname === '/api/v2.5/tagging/detection/42') {
      resources.set(url.pathname, { tags: ['synthetic'] })
      res.end(JSON.stringify(resources.get(url.pathname)))
    }
    else {
      res.writeHead(503, { 'retry-after': '0' })
      res.end(JSON.stringify({ error: { code: 'SyntheticAmbiguousWrite', message: 'Mutation recorded before response failed' } }))
    }
  } else if (url.pathname.startsWith('/api/v2.5/tagging/')) {
    res.end(JSON.stringify(resources.get(url.pathname) ?? { tags: [] }))
  } else if (req.headers.host === 'synthetic.blob.core.windows.net' && url.pathname === '/synthetic') {
    res.setHeader('content-type', 'application/xml')
    res.end('<EnumerationResults><Blobs><Blob><Name>synthetic-blob</Name><Properties><Content-Length>12</Content-Length><BlobType>BlockBlob</BlobType></Properties></Blob></Blobs><NextMarker></NextMarker></EnumerationResults>')
  } else if (req.headers.host === 'synthetic.vault.azure.net' && url.pathname === '/secrets') {
    res.end(JSON.stringify({ value: [{ id: 'https://synthetic.vault.azure.net/secrets/synthetic-secret',
      attributes: { enabled: true }, contentType: 'text/plain', value: 'CANARY-NEVER-SECRET-VALUE' }] }))
  } else if (req.headers.host === 'synthetic.azurecr.io' && url.pathname === '/acr/v1/_catalog') {
    res.end(JSON.stringify({ repositories: ['synthetic-repository'] }))
  } else if (url.pathname === '/page') {
    res.end(JSON.stringify({ value: [{ id: 'synthetic-page-1' }], nextLink: 'https://management.azure.com/page-next?api-version=2022-12-01' }))
  } else if (url.pathname === '/page-next') {
    res.end(JSON.stringify({ value: [{ id: 'synthetic-page-2' }] }))
  } else if (/^\/api\/v(2\.5|3\.4)\/detections/.test(url.pathname)) {
    res.end(JSON.stringify({ count: 0, results: [], next: null }))
  } else {
    res.end(JSON.stringify({ value: [] }))
  }
})
  server.on('connection', socket => {
    activeSockets.add(socket)
    socket.once('close', () => activeSockets.delete(socket))
  })
  byteEvidence = kubernetesBytes(server, record => requests.push(record))
  server.on('upgrade', (request, socket, head) => {
    activeUpgrades.add(socket)
    socket.once('close', () => activeUpgrades.delete(socket))
    return homeAssistant.upgrade(request, socket, head) || proxmox.upgrade(request, socket, head)
  })
  await new Promise((resolveListen, rejectListen) => {
    server.once('error', rejectListen)
    server.listen(port, host, () => {
      server.off('error', rejectListen)
      resolveListen()
    })
  })
  const address = server.address()
  const listeningPort = typeof address === 'object' && address ? address.port : port
  return {
    server,
    port: listeningPort,
    reset(options) {
      heldRequestHandler = options?.onHeldRequest
      resetState()
      for (const res of activeResponses) res.destroy()
      activeResponses.clear()
      for (const socket of activeUpgrades) socket.destroy()
      activeUpgrades.clear()
    },
    async close() {
      heldRequestHandler = undefined
      ++stateGeneration
      for (const timer of activeTimers) clearTimeout(timer)
      activeTimers.clear()
      byteEvidence?.reset?.()
      for (const socket of activeUpgrades) socket.destroy()
      activeUpgrades.clear()
      server.closeAllConnections()
      for (const socket of activeSockets) socket.destroy()
      activeSockets.clear()
      await new Promise(resolveClose => server.close(() => resolveClose()))
    },
  }
}

const isDirectRun = Boolean(process.argv[1]) && (() => {
  try { return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]) }
  catch { return fileURLToPath(import.meta.url) === resolve(process.argv[1]) }
})()

if (isDirectRun) {
  const service = await createFakeService({
    certs: process.argv[2] ?? '/certs',
    port: Number(process.argv[3] ?? 443),
    host: '0.0.0.0',
    onHeldRequest: () => process.send?.('held-request'),
  })
  console.log(`artium-test-ready ${service.port}`)
}
