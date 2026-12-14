export const pemPrefix = 'pem.'
const pemReads = new WeakMap<File, Promise<string>>()
export function readPem(file: File): Promise<string> {
  let read = pemReads.get(file)
  if (!read) pemReads.set(file, read = file.text())
  return read
}
export async function completePemFields(fields: FormData): Promise<string | undefined> {
  for (const [name, file] of Array.from(fields)) {
    if (!name.startsWith(pemPrefix) || !(file instanceof File)) continue
    fields.delete(name)
    const target = name.slice(pemPrefix.length)
    if (!file.name || !fields.has(target)) continue
    const content = await readPem(file)
    if (target === 'certificatePem' && !content.trim()) return 'The selected PEM file is empty. Choose a PEM file with certificate content.'
    fields.set(target, content)
  }
}
