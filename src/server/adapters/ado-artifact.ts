import { protectedResultLimits } from '../config.js'

export const adoArtifactBridge = `
const { writeFileSync } = await import('node:fs');
const { createRequire } = await import('node:module');
const { pathToFileURL } = await import('node:url');
const argv = process.argv.slice(2);
const resultFile = argv.splice(argv.indexOf('--artium-result'), 2)[1];
const root = createRequire(process.argv[1]).resolve('@knowttl/ado-axi/package.json');
const load = path => import(new URL(path, pathToFileURL(root)).href);
const { encode } = await import(pathToFileURL(createRequire(root).resolve('@toon-format/toon')).href);
const { parseArgs, flagString } = await load('dist/lib/args.js');
const { profileFromArgs } = await load('dist/lib/context.js');
const { requireProject } = await load('dist/lib/config.js');
const { auditRequest } = await load('dist/lib/audit.js');
const limit = ${protectedResultLimits.bytes};
const usage = new Set(['VALIDATION_ERROR', 'UNKNOWN_FLAG', 'AUTH_REQUIRED', 'NOT_FOUND', 'FORBIDDEN']);
const fail = (error, code, help = []) => {
  process.stdout.write(encode({ error, code, ...(help.length ? { help } : {}) }) + '\\n');
  process.exitCode = usage.has(code) ? 2 : 1;
};
let redirected = false;
const download = async () => {
  const args = parseArgs(argv.slice(4));
  const run = Number(args.positionals[0]);
  const name = flagString(args, 'name');
  if (!Number.isSafeInteger(run) || run < 1) return fail('a positive run id is required', 'VALIDATION_ERROR');
  if (!name?.trim()) return fail('artifact download requires --name <name>', 'VALIDATION_ERROR',
    ['Run artium-axi ado-axi pipeline runs artifact list <run-id> to see artifact names']);
  const profile = profileFromArgs(args);
  const project = requireProject(profile, 'pipeline runs artifact download');
  if (!project.trim() || project === '.' || project === '..' || project.includes('/') || project.includes('\\\\')) {
    return fail('The artifact project must be a single Azure DevOps project name or ID.', 'VALIDATION_ERROR');
  }
  const fetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    const response = await fetch(url, { ...options, redirect: 'manual' });
    redirected = response.status >= 300 && response.status < 400;
    return response;
  };
  const bytes = await auditRequest(profile, { path: '_apis/build/builds/' + run + '/artifacts', project,
    query: { artifactName: name, $format: 'zip' }, accept: 'application/zip', binaryMaxBytes: limit });
  if (bytes.length < 4 || bytes[0] !== 0x50 || bytes[1] !== 0x4b || ![0x0304, 0x0506, 0x0708].includes(bytes.readUInt16BE(2))) {
    return fail('Azure DevOps did not return an artifact ZIP.', 'RESPONSE_INVALID');
  }
  try { writeFileSync(resultFile, bytes, { mode: 0o600, flag: 'wx' }); }
  catch { return fail('The protected artifact could not be saved.', 'TEMP_UNAVAILABLE'); }
  process.stdout.write(encode({ artifact: { run, name, bytes: bytes.length, 'max-bytes': limit },
    help: ['The ZIP is available once, unextracted, through the protected result path below'] }) + '\\n');
};
try { await download(); } catch (error) {
  if (redirected) fail('The artifact requires a redirect that Artium does not follow.', 'REDIRECT_REFUSED',
    ['Download the artifact in the Azure DevOps web interface']);
  else if (error?.code === 'SIZE_LIMIT') fail('artifact exceeds the managed download limit of ' + limit + ' bytes', 'SIZE_LIMIT',
    ['Artium delivers pipeline artifacts up to the protected result limit of ' + limit + ' bytes; download larger artifacts in the Azure DevOps web interface']);
  else if (typeof error?.code === 'string' && Array.isArray(error.suggestions)) fail(error.message, error.code, error.suggestions);
  else fail(error instanceof Error ? error.message : String(error), 'UNKNOWN');
}
`
