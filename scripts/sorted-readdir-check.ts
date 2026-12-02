import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { sortedReaddirSync } from './sorted-readdir.mjs'

const directory = process.argv[2] ?? fileURLToPath(new URL('./', import.meta.url))
const targetScript = /(?:-inventory|awx-parity)\.(?:ts|mjs)$/
const fsModules = new Set(['fs', 'node:fs', 'fs/promises', 'node:fs/promises'])
const forbiddenNames = new Set(['readdir', 'readdirSync'])
const failures: string[] = []

function lineOf(source: ts.SourceFile, node: ts.Node) {
  return source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1
}

function inspectFile(file: string, content: string) {
  const source = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true)
  const fsNamespaces = new Set<string>()
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && fsModules.has(node.moduleSpecifier.text)) {
      const clause = node.importClause
      if (clause?.name) fsNamespaces.add(clause.name.text)
      if (clause?.namedBindings && ts.isNamespaceImport(clause.namedBindings)) {
        fsNamespaces.add(clause.namedBindings.name.text)
      }
      if (clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const element of clause.namedBindings.elements) {
          const imported = element.propertyName?.text ?? element.name.text
          if (imported === 'promises') fsNamespaces.add(element.name.text)
          if (forbiddenNames.has(imported)) {
            failures.push(`${file}:${lineOf(source, element)}: direct ${imported} import; use sortedReaddirSync or sortedReaddirEntriesSync from ./sorted-readdir.mjs`)
          }
        }
      }
    }
    if (ts.isCallExpression(node)) {
      const callee = node.expression
      if (ts.isIdentifier(callee) && forbiddenNames.has(callee.text)) {
        failures.push(`${file}:${lineOf(source, node)}: direct ${callee.text} call; use sortedReaddirSync or sortedReaddirEntriesSync from ./sorted-readdir.mjs`)
      } else if (ts.isPropertyAccessExpression(callee) && forbiddenNames.has(callee.name.text)) {
        const target = callee.expression
        const directFs = ts.isIdentifier(target) && fsNamespaces.has(target.text)
        const promisesFs = ts.isPropertyAccessExpression(target) && target.name.text === 'promises'
          && ts.isIdentifier(target.expression) && fsNamespaces.has(target.expression.text)
        if (directFs || promisesFs) {
          failures.push(`${file}:${lineOf(source, node)}: direct ${callee.getText(source)} call; use sortedReaddirSync or sortedReaddirEntriesSync from ./sorted-readdir.mjs`)
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
}

const files = sortedReaddirSync(directory).filter(name => targetScript.test(name))
for (const file of files) inspectFile(file, readFileSync(join(directory, file), 'utf8'))
if (failures.length) {
  for (const failure of failures) console.error(`sorted readdir: ${failure}`)
  process.exitCode = 1
} else {
  console.log(`sorted readdir: ${files.length} inventory scripts checked, none use raw readdir`)
}
