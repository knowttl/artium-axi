import type { Proof } from './guard-proofs.js'

export type RunResult = {
  ran: number
  passed: number
  failure: string | undefined
  message: string
  status: number | null
  unexpectedFailures?: string[]
}

export type Verdict = { held: boolean; restoredOk: boolean }

export function judgeProof(mutated: RunResult, restored: RunResult, scratch: string | undefined): Verdict {
  const restoredOk = restored.status === 0 && restored.failure === undefined && restored.passed > 0
  const failedAsExpected = mutated.status !== 0 && mutated.failure !== undefined && (mutated.unexpectedFailures ?? []).length === 0
  const namesScratch = scratch === undefined || (mutated.message.includes(scratch) && !restored.message.includes(scratch))
  return { held: failedAsExpected && namesScratch && restoredOk, restoredOk }
}

export function commandFor(proof: Proof): 'gate' | 'vitest' {
  return 'create' in proof.apply ? 'gate' : 'vitest'
}
