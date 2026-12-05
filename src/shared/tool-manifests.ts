import falcon from '../../tools/inventories/falcon-axi.json' with { type: 'json' }
import vectra from '../../tools/inventories/vectra-axi.json' with { type: 'json' }
import az from '../../tools/inventories/az-axi.json' with { type: 'json' }
import mg from '../../tools/inventories/mg-axi.json' with { type: 'json' }
import ldap from '../../tools/inventories/ldap-axi.json' with { type: 'json' }
import ado from '../../tools/inventories/ado-axi.json' with { type: 'json' }
import gh from '../../tools/inventories/gh-axi.json' with { type: 'json' }
import awx from '../../tools/inventories/awx-axi.json' with { type: 'json' }
import tenable from '../../tools/inventories/tenable-axi.json' with { type: 'json' }
import hybrid from '../../tools/inventories/hybrid-axi.json' with { type: 'json' }
import beyondtrust from '../../tools/inventories/beyondtrust-axi.json' with { type: 'json' }
import checkpoint from '../../tools/inventories/checkpoint-axi.json' with { type: 'json' }
import unifi from '../../tools/inventories/unifi-axi.json' with { type: 'json' }
import proxmox from '../../tools/inventories/proxmox-axi.json' with { type: 'json' }
import gitea from '../../tools/inventories/gitea-axi.json' with { type: 'json' }
import technitium from '../../tools/inventories/technitium-axi.json' with { type: 'json' }
import shodan from '../../tools/inventories/shodan-axi.json' with { type: 'json' }
import kubernetes from '../../tools/inventories/kubernetes-axi.json' with { type: 'json' }
import ssh from '../../tools/inventories/ssh-axi.json' with { type: 'json' }
import ha from '../../tools/inventories/ha-axi.json' with { type: 'json' }

const rest = {
  tool: 'rest-axi',
  version: '0.1.0',
  sources: [] as { path: string, sha256: string }[],
  adapterBoundary: {
    inputFileFlags: ['file'],
    unsafeOverrides: [] as string[],
  },
  discovery: {
    commands: ['list', 'describe', 'doctor', 'call'],
    example: ['list'],
    help: 'Built-in multi-instance REST client. Run artium-axi rest-axi list, describe <instance>, doctor <instance> or call <instance> <METHOD> <path>.',
  },
  commands: [
    { command: 'list', effect: 'read', flags: {} },
    { command: 'describe', effect: 'read', flags: {} },
    { command: 'doctor', effect: 'read', flags: {} },
    { command: 'call', effect: 'write', flags: { query: 'value', header: 'value', body: 'value', json: 'value', file: 'value', stdin: 'boolean', timeout: 'value', 'max-bytes': 'value', 'include-headers': 'boolean' } },
  ],
}

export const toolManifests = { 'gh-axi': gh, 'falcon-axi': falcon, 'vectra-axi': vectra, 'az-axi': az, 'mg-axi': mg, 'ldap-axi': ldap, 'ado-axi': ado, 'awx-axi': awx, 'tenable-axi': tenable, 'hybrid-axi': hybrid, 'checkpoint-axi': checkpoint, 'beyondtrust-axi': beyondtrust, 'unifi-axi': unifi, 'proxmox-axi': proxmox, 'technitium-axi': technitium, 'shodan-axi': shodan, 'gitea-axi': gitea, 'kubernetes-axi': kubernetes, 'ssh-axi': ssh, 'ha-axi': ha, 'rest-axi': rest }
