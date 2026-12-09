export type RunResult = { ran: number; passed: number; failure: string | undefined; message: string }

export type Verdict = { held: boolean; restoredOk: boolean }

export function judgeProof(mutated: RunResult, restored: RunResult, scratch: string | undefined): Verdict {
  const restoredOk = restored.failure === undefined && restored.passed > 0
  const held = mutated.failure !== undefined && (scratch !== undefined ? mutated.message.includes(scratch) && !restored.message.includes(scratch) : restoredOk)
  return { held, restoredOk }
}
