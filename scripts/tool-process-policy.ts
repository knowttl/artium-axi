import { readFileSync, readdirSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

// Every process the server starts is a tool's, and src/server/tool-process.ts gives each one the tool's hosted marker.
// This check refuses node:child_process anywhere else in the server, so no start path can leave the marker out.
// The same file loads tool code into the server with the marker set. A new computed import elsewhere is refused. The ones listed load other tools or adapters.
const root = fileURLToPath(new URL(process.argv[2] ?? '../src/server/', import.meta.url))
const owner = 'tool-process.ts'
const processModules = new Set(['child_process', 'node:child_process'])
const otherImports: Record<string, number> = { 'adapters/standard.ts': 2, 'runner/runner.ts': 1, 'ssh-executions.ts': 1 }
const failures: string[] = []

const typeOnly = (node: ts.ImportDeclaration | ts.ExportDeclaration) => ts.isImportDeclaration(node)
  ? Boolean(node.importClause?.isTypeOnly || node.importClause && !node.importClause.name && node.importClause.namedBindings && ts.isNamedImports(node.importClause.namedBindings) && node.importClause.namedBindings.elements.every(e => e.isTypeOnly))
  : node.isTypeOnly

function inspect(directory: string) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name)
    if (entry.isDirectory()) { inspect(path); continue }
    if (!/\.[cm]?[jt]s$/.test(entry.name) || /\.test\.[cm]?[jt]s$/.test(entry.name)) continue
    const name = relative(root, path)
    if (name === owner) continue
    const source = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest, true)
    let computed = 0
    const visit = (node: ts.Node) => {
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword && !ts.isStringLiteralLike(node.arguments[0]!)) computed++
      if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)
        && processModules.has(node.moduleSpecifier.text) && !typeOnly(node)) failures.push(`${name}: starts processes outside ${owner}`)
      if (ts.isCallExpression(node) && node.arguments.some(a => ts.isStringLiteralLike(a) && processModules.has(a.text))) failures.push(`${name}: loads node:child_process outside ${owner}`)
      ts.forEachChild(node, visit)
    }
    visit(source)
    if (computed > (otherImports[name] ?? 0)) failures.push(`${name}: loads tool code outside ${owner}`)
  }
}

inspect(root)
if (failures.length) throw new Error(`${failures.join('\n')}\nStart tool processes with spawnTool, forkTool or execToolSync in src/server/${owner}, which sets the tool's hosted marker. Load tool code with importTool, which sets it too.`)
console.log(`tool process policy: every server process starts through ${owner}`)
