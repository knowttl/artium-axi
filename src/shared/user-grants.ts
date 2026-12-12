import { z } from 'zod'
import shodanInventory from '../../tools/inventories/shodan-axi.json' with { type: 'json' }
import { kubernetesSessionKind } from './kubernetes.js'

export interface UserGrantPolicy { title: string; description: string; operations: readonly { id: string, label: string }[] }
const unique = <T extends { id: string }>(items: T[]) => [...new Map(items.map(i => [i.id, i])).values()]
const confirmed = (kind: string) => shodanInventory.confirmedWrites.filter(e => e.kind === kind)

export const userGrantPolicies: Record<string, Record<string, UserGrantPolicy>> = {
  'kubernetes-axi': {
    sessions: { title: 'Interactive sessions', description: 'People who may start bounded watch, logs, exec, attach, apply, create, cp and port-forward sessions.', operations: kubernetesSessionKind.options.map(k => ({ id: k, label: k })) },
  },
  'shodan-axi': {
    scans: { title: 'Scans', description: 'People who may submit scans. Collecting results also needs a stream session grant for OP-046.', operations: [{ id: 'OP-009', label: 'scan submit' }] },
    sessions: { title: 'Stream sessions', description: 'People who may start banner and threat stream sessions.', operations: shodanInventory.streamCommands.filter(e => /^OP-\d{3}$/.test(e.operation)).flatMap(e => [e.operation, ...e.selectors].map(id => ({ id, label: e.command }))) },
    writes: { title: 'Confirmed writes', description: 'People who may run each confirmed alert, notifier and organization change.', operations: unique(confirmed('write').flatMap(e => e.grants.map(id => ({ id, label: e.command })))) },
    exports: { title: 'Exports', description: 'People who may start retained download exports.', operations: confirmed('export').map(e => ({ id: e.grants[0]!, label: e.command })) },
  },
}
export const userGrantPolicyNameSchema = z.enum(['sessions', 'scans', 'writes', 'exports'])
