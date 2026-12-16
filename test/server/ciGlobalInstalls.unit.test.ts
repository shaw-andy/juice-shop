/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'

const repoRoot = path.resolve(__dirname, '../..')
const buildFiles = ['.github/workflows/ci.yml', '.github/workflows/release.yml', 'Dockerfile']
const exactPackageSpec = /^(@[^/@\s]+\/)?[^/@\s]+@\d+\.\d+\.\d+$/

function variables (text: string) {
  const vars: Record<string, string> = {}
  for (const match of text.matchAll(/^\s*(?:ARG\s+)?([A-Z][A-Z0-9_]*)(?::\s*|=)'([^']*)'/gm)) {
    vars[match[1]] = match[2]
  }
  return vars
}

function globalInstalls (text: string) {
  const vars = variables(text)
  return text.split('\n')
    .filter((line) => /\bnpm\s+(install|i)\b/.test(line) && /\s(-g|--global)\b/.test(line))
    .map((line) => line
      .replace(/\$\{\{\s*env\.([A-Z0-9_]+)\s*\}\}|\$\{?([A-Z][A-Z0-9_]*)\}?/g, (_, a: string | undefined, b: string | undefined) => vars[a ?? b ?? ''] ?? `<undefined ${a ?? b}>`)
      .trim())
}

void describe('global npm installs in CI and image builds', () => {
  for (const file of buildFiles) {
    const installs = globalInstalls(fs.readFileSync(path.join(repoRoot, file), 'utf8'))

    void it(`${file} disables install scripts for every global install`, () => {
      for (const line of installs) {
        assert.ok(line.includes('--ignore-scripts'), `${file}: ${line}`)
      }
    })

    void it(`${file} pins every globally installed package to an exact version`, () => {
      for (const line of installs) {
        const specs = line.slice(line.search(/\bnpm\s+(install|i)\b/)).split(/\s+/).slice(2).filter((token) => !token.startsWith('-'))
        assert.ok(specs.length > 0, `${file}: ${line}`)
        for (const spec of specs) {
          assert.match(spec, exactPackageSpec, `${file}: ${line}`)
        }
      }
    })
  }
})
