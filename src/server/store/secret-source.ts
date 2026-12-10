import { ArtiumError } from '../../shared/errors.js'
import type { CredentialReference, CredentialStore } from './credential-store.js'
import type { CredentialTrust } from './trusted-certificates.js'
import { isAwxOriginOnly } from './credential-store.js'
import type { KeyVaultSecrets } from '../key-vault.js'

export interface SecretSource {
  getCredential(reference: CredentialReference): Promise<unknown>
  getSettings?(reference: CredentialReference): Record<string, unknown>
  getTrust?(reference: CredentialReference): readonly CredentialTrust[]
}

export class EmbeddedSecretSource implements SecretSource {
  constructor(private readonly store: Pick<CredentialStore, 'readCredential' | 'readToolSettings' | 'readCredentialTrust'>,
    private readonly keyVaults?: Pick<KeyVaultSecrets, 'resolve'>) {}

  getTrust(reference: CredentialReference): readonly CredentialTrust[] {
    return this.store.readCredentialTrust?.(reference) ?? []
  }

  getSettings(reference: CredentialReference): Record<string, unknown> {
    return this.store.readToolSettings?.(reference.tool) ?? {}
  }

  async getCredential(reference: CredentialReference): Promise<unknown> {
    const credential = this.store.readCredential(reference)
    if (credential === undefined) throw new ArtiumError('REVISION_CONFLICT')
    if (isAwxOriginOnly(reference.tool, credential)) throw new ArtiumError('CREDENTIAL_NOT_CONFIGURED')
    return this.keyVaults ? this.keyVaults.resolve(credential) : credential
  }
}
