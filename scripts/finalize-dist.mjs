import { readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_DIST_DIR = join(PACKAGE_ROOT, 'dist')

const RELATIVE_FROM_TS = /(from\s+['"]\.\.?\/[^'"]+?)(?<!\.d)\.ts(['"])/gu
const RELATIVE_IMPORT_TS = /(import\(\s*['"]\.\.?\/[^'"]+?)(?<!\.d)\.ts(['"]\s*\))/gu

export function rewriteDtsRelativeExtensions(content) {
  return content.replace(RELATIVE_FROM_TS, '$1.js$2').replace(RELATIVE_IMPORT_TS, '$1.js$2')
}

export function cleanDist(distDir = DEFAULT_DIST_DIR) {
  rmSync(distDir, { recursive: true, force: true })
}

function collectDtsFiles(dir) {
  const results = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) results.push(...collectDtsFiles(full))
    else if (entry.name.endsWith('.d.ts')) results.push(full)
  }
  return results
}

export function rewriteDistDts(distDir = DEFAULT_DIST_DIR) {
  let updated = 0
  for (const file of collectDtsFiles(distDir)) {
    const before = readFileSync(file, 'utf8')
    const after = rewriteDtsRelativeExtensions(before)
    if (after !== before) {
      writeFileSync(file, after, 'utf8')
      updated += 1
    }
  }
  return updated
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const command = process.argv[2]
  const targetDir = process.argv[3] ? resolve(process.argv[3]) : DEFAULT_DIST_DIR
  if (command === 'clean') {
    cleanDist(targetDir)
  } else if (command === 'rewrite-dts') {
    rewriteDistDts(targetDir)
  } else {
    console.error('Usage: node scripts/finalize-dist.mjs <clean|rewrite-dts> [distDir]')
    process.exit(1)
  }
}
