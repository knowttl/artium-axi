/**
 * Runs an access-changing admin command as an administrator does: its dry run, then the save with the fingerprint that dry run printed.
 * A dry run that finds nothing to change prints no fingerprint, and its output is the answer.
 */
export async function previewThenSave<R extends { stdout: string }, A extends unknown[]>(run: (args: string[], ...rest: A) => Promise<R>, args: string[], ...rest: A): Promise<R> {
  const json = args.includes('--json'), dryRun = await run([...args, '--dry-run', ...json ? [] : ['--json']], ...rest)
  const { accessFingerprint } = JSON.parse(dryRun.stdout) as { accessFingerprint?: string }
  if (accessFingerprint === undefined) return json ? dryRun : run([...args, '--dry-run'], ...rest)
  return run([...args, '--access-fingerprint', accessFingerprint], ...rest)
}
