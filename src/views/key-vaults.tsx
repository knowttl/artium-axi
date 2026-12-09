import { Badge } from '@astryxdesign/core/Badge'
import { Button } from '@astryxdesign/core/Button'
import { EmptyState } from '@astryxdesign/core/EmptyState'
import { HStack } from '@astryxdesign/core/HStack'
import { Table, TableBody, TableCell, TableHeader, TableHeaderCell, TableRow } from '@astryxdesign/core/Table'
import { Text } from '@astryxdesign/core/Text'
import { VisuallyHidden } from '@astryxdesign/core/VisuallyHidden'
import { VStack } from '@astryxdesign/core/VStack'
import type { KeyVault } from '../shared/key-vault.js'
import { ActionForm, Revision } from './action-form.js'
import { Panel } from './panel.js'
import { Sheet, sheetTrigger } from './sheet.js'

export interface KeyVaultsProps {
  vaults: KeyVault[]
  csrf: string
}

const page = '/admin/settings/key-vaults'
const api = '/v1/admin/key-vaults'

function VaultSheet({ vault, csrf }: { vault?: KeyVault, csrf: string }) {
  const name = vault ? `vault-${vault.name}` : 'add-vault'
  const id = (field: string) => `${name}-${field}`
  const field = (key: string, label: string, value: string, required = true) => (
    <label htmlFor={id(key)}>{label}<input id={id(key)} name={key} className="input mono" defaultValue={value} required={required} autoComplete="off" /></label>
  )
  return (
    <Sheet name={name} open={false} closeHref={page} title={vault ? `Edit ${vault.name}` : 'Add a Key Vault'}
      description="The app identity needs the Key Vault Secrets User role on the vault." submit={vault ? 'Save vault' : 'Add vault'}
      action={api} method="PUT" csrf={csrf} consequence="Save this Key Vault and use it for secret references?" successUrl={page}>
      <Revision value={vault?.revision ?? 0} />
      {vault ? <input type="hidden" name="name" value={vault.name} /> : field('name', 'Name', '')}
      {field('url', 'Vault URL', vault?.url ?? '')}
      {field('tenantId', 'Directory (tenant) ID', vault?.tenantId ?? '')}
      {field('clientId', 'Application (client) ID', vault?.clientId ?? '')}
      <label htmlFor={id('auth')}>Authentication
        <select id={id('auth')} name="auth" className="select" defaultValue={vault?.auth ?? 'secret'}>
          <option value="secret">Client secret</option>
          <option value="certificate">Certificate</option>
        </select>
      </label>
      <label htmlFor={id('clientSecret')}>Client secret<input id={id('clientSecret')} name="clientSecret" type="password" className="input" autoComplete="new-password" /></label>
      <label htmlFor={id('certificatePem')}>Certificate and private key (PEM)<textarea id={id('certificatePem')} name="certificatePem" rows={6} className="input mono" autoComplete="off" /></label>
      <label htmlFor={id('certificatePassword')}>Private key password (optional)<input id={id('certificatePassword')} name="certificatePassword" type="password" className="input" autoComplete="new-password" /></label>
      {vault && <Text as="p" type="supporting">Leave the secret or certificate blank to keep it for the same tenant, client and method.</Text>}
      <label htmlFor={id('cacheSeconds')}>Cache seconds (0 to 300, 0 disables)<input id={id('cacheSeconds')} name="cacheSeconds" type="number" min={0} max={300} data-type="number" className="input" defaultValue={vault?.cacheSeconds ?? 300} required /></label>
      <label className="check"><input type="checkbox" name="default" data-type="boolean" defaultChecked={vault?.default ?? false} /> Default vault</label>
    </Sheet>
  )
}

export function KeyVaults({ vaults, csrf }: KeyVaultsProps) {
  return (
    <VStack gap={4}>
      <Panel title="Vaults" description="Set a tool secret to keyvault:[vault/]secret-name[#version] to read it from a vault."
        actions={<Button label="Add vault" variant="primary" size="sm" {...sheetTrigger('sheet-add-vault')} />}>
        {vaults.length ? (
          <Table aria-label="Key Vaults" scrollWrapper={({ children }) => <div className="table-wrap">{children}</div>}>
            <TableHeader>
              <TableRow isHeaderRow>
                <TableHeaderCell scope="col">Vault</TableHeaderCell>
                <TableHeaderCell scope="col">Authentication</TableHeaderCell>
                <TableHeaderCell scope="col"><VisuallyHidden>Actions</VisuallyHidden></TableHeaderCell>
              </TableRow>
            </TableHeader>
            <TableBody>
              {vaults.map(vault => (
                <TableRow key={vault.name}>
                  <TableCell>
                    <VStack gap={0}>
                      <HStack gap={1}><strong>{vault.name}</strong>{vault.default && <Badge label="Default" variant="neutral" />}</HStack>
                      <Text type="supporting"><code>{vault.url}</code></Text>
                    </VStack>
                  </TableCell>
                  <TableCell data-label="Authentication">{vault.auth === 'secret' ? 'Client secret' : 'Certificate'}, cache {vault.cacheSeconds}s</TableCell>
                  <TableCell>
                    <HStack gap={2} wrap="wrap">
                      <ActionForm action={`${api}/${vault.name}/check`} method="POST" csrf={csrf} successMessage={`Secret read access confirmed for ${vault.name}.`}>
                        <Button type="submit" label={`Check ${vault.name}`} variant="secondary" size="sm">Check</Button>
                      </ActionForm>
                      <Button label={`Edit ${vault.name}`} variant="secondary" size="sm" {...sheetTrigger(`sheet-vault-${vault.name}`)}>Edit</Button>
                      <ActionForm action={`${api}/${vault.name}`} method="DELETE" csrf={csrf} successUrl={page}
                        confirmation={{ consequence: `Remove ${vault.name}? Tool secrets that reference it will stop working.`, action: 'Remove vault', typedName: vault.name }}>
                        <Revision value={vault.revision} />
                        <Button type="submit" label={`Remove ${vault.name}`} variant="destructive" size="sm">Remove</Button>
                      </ActionForm>
                    </HStack>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : <EmptyState title="No Key Vaults yet" headingLevel={3} description="Add one, then check it." />}
      </Panel>
      <VaultSheet csrf={csrf} />
      {vaults.map(vault => <VaultSheet key={`${vault.name}-${vault.revision}`} vault={vault} csrf={csrf} />)}
    </VStack>
  )
}
