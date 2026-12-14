import { z } from 'zod'
import { adminCertificateRoutes, instanceNameSchema, toolSchema } from '../../shared/api.js'
import { ArtiumError } from '../../shared/errors.js'
import type { Client } from '../http.js'
import { requireCachedReauthTicket } from '../reauth.js'
import type { AdminOutputGuard } from '../secrets.js'
import { computeChanges, emitDryRun, emitStructured, handleGroupHelp, parseCommandArgs } from './plan.js'

type ToolName = z.infer<typeof toolSchema>

const certsHelpText = [
  'purpose: Inspect, trust, adopt hostnames for, and remove TLS certificates on tools and instances.',
  'usage: artium-axi admin certs <list|inspect|trust|use-name|remove> [options]',
  'commands[5]{command,purpose}:',
  '  list,"List trusted certificates for a tool or instance."',
  '  inspect,"Inspect the upstream TLS certificate chain for a tool or instance."',
  '  trust,"Trust an inspected certificate using --mode ca or --mode pin."',
  '  use-name,"Adopt the inspected certificate hostname on the credential."',
  '  remove,"Remove a trusted certificate by ID."',
  'flags[2]:',
  '  - "--help (show help)"',
  '  - "--json (emit JSON output)"',
  'example: artium-axi admin certs list falcon-axi prod',
].join('\n') + '\n'

function parseToolName(raw: string): ToolName {
  const parsed = toolSchema.safeParse(raw)
  if (!parsed.success) {
    throw new ArtiumError('INVALID_INPUT', `Unknown tool ${JSON.stringify(raw)}.`, `Valid tools: ${toolSchema.options.join(', ')}.`)
  }
  return parsed.data
}

function parseInstanceName(raw: string): string {
  const parsed = instanceNameSchema.safeParse(raw)
  if (!parsed.success) {
    throw new ArtiumError('INVALID_INPUT', `Invalid instance name ${JSON.stringify(raw)}.`, 'Use a valid instance name.')
  }
  return parsed.data
}

function certBasePath(tool: ToolName, instance?: string): string {
  return instance === undefined
    ? `/v1/admin/tools/${encodeURIComponent(tool)}/certificates`
    : `/v1/admin/tools/${encodeURIComponent(tool)}/instances/${encodeURIComponent(instance)}/certificates`
}

function targetLabel(tool: ToolName, instance?: string): string {
  return instance === undefined ? tool : `${tool}/${instance}`
}

export async function adminCertsCommand(
  args: string[],
  createClient: () => Client,
  guard: AdminOutputGuard,
  environment = process.env,
): Promise<void> {
  if (handleGroupHelp(args, {
    helpText: certsHelpText,
    usage: 'artium-axi admin certs <list|inspect|trust|use-name|remove> [options]',
  }, guard)) return

  const action = args[0]!
  const rest = args.slice(1)
  const authed = () => {
    const client = createClient()
    const ticket = requireCachedReauthTicket(client, guard, { environment })
    return { client, ticket, headers: { 'x-artium-reauth-ticket': ticket } }
  }

  if (action === 'list') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--full': 'boolean' },
      minPositionals: 1,
      maxPositionals: 2,
      usage: 'artium-axi admin certs list <tool> [instance] [--full] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin certs list <tool> [instance] [--full] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const instance = parsed.positionals[1] ? parseInstanceName(parsed.positionals[1]) : undefined
    const { client, headers } = authed()
    const response = adminCertificateRoutes.list.response.parse(
      await client.authenticated(certBasePath(tool, instance), 'GET', undefined, undefined, headers),
    )
    if (parsed.json) { emitStructured(guard, response, true); return }
    const count = `${response.certificates.length} of ${response.certificates.length} total`
    if (response.certificates.length === 0) {
      emitStructured(guard, { certificates: '0 trusted certificates found', count }, false)
      return
    }
    const rows = parsed.booleans.has('--full')
      ? response.certificates
      : response.certificates.map(cert => ({
        id: cert.id,
        mode: cert.mode,
        endpoint: cert.endpoint,
        subject: cert.certificate.subject,
        fingerprint: cert.leafFingerprint ?? cert.certificate.fingerprint,
      }))
    emitStructured(guard, { count, certificates: rows }, false)
    return
  }

  if (action === 'inspect') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--endpoint-index': 'string' },
      minPositionals: 1,
      maxPositionals: 2,
      usage: 'artium-axi admin certs inspect <tool> [instance] [--endpoint-index <n>] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin certs inspect <tool> [instance] [--endpoint-index <n>] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const instance = parsed.positionals[1] ? parseInstanceName(parsed.positionals[1]) : undefined
    const indexRaw = parsed.strings.get('--endpoint-index')
    let endpointIndex = 0
    if (indexRaw !== undefined) {
      if (!/^\d+$/.test(indexRaw)) {
        throw new ArtiumError('INVALID_INPUT', 'Invalid --endpoint-index.', 'Pass a non-negative integer for --endpoint-index.')
      }
      endpointIndex = Number(indexRaw)
    }
    const { client, headers } = authed()
    const inspection = adminCertificateRoutes.inspect.response.parse(
      await client.authenticated(`${certBasePath(tool, instance)}/inspect`, 'POST', { endpointIndex }, undefined, headers),
    )
    if (parsed.json) { emitStructured(guard, inspection, true); return }
    const leaf = inspection.chain[0]
    emitStructured(guard, {
      inspectionId: inspection.inspectionId,
      endpoint: inspection.endpoint,
      hostname: inspection.hostname,
      verificationError: inspection.verificationError,
      reason: inspection.reason,
      trustMode: inspection.trustMode,
      rotation: inspection.rotation,
      pinRequired: inspection.pinRequired,
      leaf: leaf ? {
        subject: leaf.subject,
        issuer: leaf.issuer,
        fingerprint: leaf.fingerprint,
        selfSigned: leaf.selfSigned,
        expiresAt: leaf.expiresAt,
      } : null,
      anchor: {
        subject: inspection.anchor.subject,
        fingerprint: inspection.anchor.fingerprint,
        ca: inspection.anchor.ca,
      },
      warnings: inspection.warnings,
      ...(inspection.nameChange ? { nameChange: inspection.nameChange } : {}),
      next: leaf
        ? `artium-axi admin certs trust ${tool}${instance ? ` ${instance}` : ''} --inspection ${inspection.inspectionId} --fingerprint ${leaf.fingerprint} --mode ${inspection.pinRequired || leaf.selfSigned ? 'pin' : 'ca'}`
        : undefined,
    }, false)
    return
  }

  if (action === 'trust') {
    const parsed = parseCommandArgs(rest, {
      flags: {
        '--inspection': 'string',
        '--fingerprint': 'string',
        '--mode': 'string',
        '--replace': 'boolean',
        '--fill-fields': 'boolean',
        '--dry-run': 'boolean',
      },
      minPositionals: 1,
      maxPositionals: 2,
      usage: 'artium-axi admin certs trust <tool> [instance] --inspection <id> --fingerprint <sha256> --mode <ca|pin> [--replace] [--fill-fields] [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin certs trust <tool> [instance] --inspection <id> --fingerprint <sha256> --mode <ca|pin> [--replace] [--fill-fields] [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const instance = parsed.positionals[1] ? parseInstanceName(parsed.positionals[1]) : undefined
    const inspectionId = parsed.strings.get('--inspection')
    const confirmedFingerprint = parsed.strings.get('--fingerprint')
    const mode = parsed.strings.get('--mode')
    if (!inspectionId) {
      throw new ArtiumError('INVALID_INPUT', 'Missing required --inspection <id>.', 'Run artium-axi admin certs inspect first to obtain an inspection ID.')
    }
    if (!confirmedFingerprint) {
      throw new ArtiumError('INVALID_INPUT', 'Missing required --fingerprint <sha256>.', 'Pass the SHA-256 fingerprint from certs inspect.')
    }
    if (mode !== 'ca' && mode !== 'pin') {
      throw new ArtiumError('INVALID_INPUT', 'Missing or invalid --mode.', 'Choose --mode ca or --mode pin.')
    }
    const replace = parsed.booleans.has('--replace')
    const fillFields = parsed.booleans.has('--fill-fields')
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'certs.trust',
        target: targetLabel(tool, instance),
        changes: computeChanges({}, { inspectionId, confirmedFingerprint, mode, replace, fillFields }),
        next: `artium-axi admin certs trust ${tool}${instance ? ` ${instance}` : ''} --inspection ${inspectionId} --fingerprint ${confirmedFingerprint} --mode ${mode}${replace ? ' --replace' : ''}${fillFields ? ' --fill-fields' : ''}`,
        json: parsed.json,
      })
      return
    }
    const { client, headers } = authed()
    const result = adminCertificateRoutes.trust.response.parse(
      await client.authenticated(`${certBasePath(tool, instance)}/trust`, 'POST', {
        inspectionId,
        confirmedFingerprint,
        mode,
        replace,
        fillFields,
      }, undefined, headers),
    )
    emitStructured(guard, { status: 'trusted', target: targetLabel(tool, instance), mode, trusted: result.trusted }, parsed.json)
    return
  }

  if (action === 'use-name') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--inspection': 'string', '--dry-run': 'boolean' },
      minPositionals: 1,
      maxPositionals: 2,
      usage: 'artium-axi admin certs use-name <tool> [instance] --inspection <id> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin certs use-name <tool> [instance] --inspection <id> [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const instance = parsed.positionals[1] ? parseInstanceName(parsed.positionals[1]) : undefined
    const inspectionId = parsed.strings.get('--inspection')
    if (!inspectionId) {
      throw new ArtiumError('INVALID_INPUT', 'Missing required --inspection <id>.', 'Run artium-axi admin certs inspect first to obtain an inspection ID.')
    }
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'certs.use-name',
        target: targetLabel(tool, instance),
        changes: computeChanges({}, { inspectionId }),
        next: `artium-axi admin certs use-name ${tool}${instance ? ` ${instance}` : ''} --inspection ${inspectionId}`,
        json: parsed.json,
      })
      return
    }
    const { client, headers } = authed()
    const result = adminCertificateRoutes.useName.response.parse(
      await client.authenticated(`${certBasePath(tool, instance)}/use-name`, 'POST', { inspectionId }, undefined, headers),
    )
    emitStructured(guard, { status: 'updated', target: targetLabel(tool, instance), updated: result.updated }, parsed.json)
    return
  }

  if (action === 'remove') {
    const parsed = parseCommandArgs(rest, {
      flags: { '--dry-run': 'boolean' },
      minPositionals: 2,
      maxPositionals: 3,
      usage: 'artium-axi admin certs remove <tool> [instance] <cert-id> [--dry-run] [--json]',
    })
    if (parsed.help) { guard.write('stdout', 'usage: artium-axi admin certs remove <tool> [instance] <cert-id> [--dry-run] [--json]\n'); return }
    const tool = parseToolName(parsed.positionals[0]!)
    const instance = parsed.positionals.length === 3 ? parseInstanceName(parsed.positionals[1]!) : undefined
    const certId = parsed.positionals.length === 3 ? parsed.positionals[2]! : parsed.positionals[1]!
    if (parsed.booleans.has('--dry-run')) {
      emitDryRun(guard, {
        action: 'certs.remove',
        target: targetLabel(tool, instance),
        changes: computeChanges({ id: certId }, { id: null }),
        next: `artium-axi admin certs remove ${tool}${instance ? ` ${instance}` : ''} ${certId}`,
        json: parsed.json,
      })
      return
    }
    const { client, headers } = authed()
    const result = adminCertificateRoutes.remove.response.parse(
      await client.authenticated(certBasePath(tool, instance), 'DELETE', { id: certId }, undefined, headers),
    )
    emitStructured(guard, { status: 'removed', target: targetLabel(tool, instance), id: certId, removed: result.removed }, parsed.json)
    return
  }

  const token = action.split('=')[0]
  throw new ArtiumError(
    'INVALID_INPUT',
    `Unknown certs subcommand ${JSON.stringify(token)}.`,
    'Valid subcommands: list, inspect, trust, use-name, remove.',
  )
}
