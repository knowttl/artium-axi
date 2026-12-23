import type { z } from 'zod'
import type { toolSchema } from './api.js'

// Product names, shared by the server pages and the browser, which names tools in every access preview.
export const toolProducts: Record<z.infer<typeof toolSchema>, { name: string, mark: string }> = {
  'ssh-axi': { name: 'SSH', mark: 'SH' }, 'technitium-axi': { name: 'Technitium DNS', mark: 'TD' }, 'shodan-axi': { name: 'Shodan', mark: 'SD' },
  'gitea-axi': { name: 'Gitea', mark: 'GT' }, 'kubernetes-axi': { name: 'Kubernetes', mark: 'K8' }, 'unifi-axi': { name: 'UniFi', mark: 'UN' },
  'proxmox-axi': { name: 'Proxmox', mark: 'PX' }, 'falcon-axi': { name: 'CrowdStrike Falcon', mark: 'FA' }, 'vectra-axi': { name: 'Vectra', mark: 'VE' },
  'mg-axi': { name: 'Microsoft Graph', mark: 'MG' }, 'ldap-axi': { name: 'LDAP', mark: 'LD' }, 'az-axi': { name: 'Azure', mark: 'AZ' },
  'ado-axi': { name: 'Azure DevOps', mark: 'AD' }, 'awx-axi': { name: 'AWX', mark: 'AW' }, 'gh-axi': { name: 'GitHub', mark: 'GH' },
  'tenable-axi': { name: 'Tenable One', mark: 'TE' }, 'hybrid-axi': { name: 'Hybrid Analysis', mark: 'HA' }, 'checkpoint-axi': { name: 'Check Point Email', mark: 'CP' },
  'beyondtrust-axi': { name: 'BeyondTrust PM Cloud', mark: 'BT' }, 'ha-axi': { name: 'Home Assistant', mark: 'HS' }, 'rest-axi': { name: 'REST APIs', mark: 'RS' },
}
