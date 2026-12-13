/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { checkCorrectFix } from '../../routes/vulnCodeFixes'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')

// A new codefix sample whose info document, once parsed with the full JS schema,
// places a function where the consistency check and the fix verdict both call `fixes.find`.
function infoThatRunsTouch (): string {
  return [
    'fixes:',
    '  find: !!js/function >-',
    '    function () { process.getBuiltinModule("node:child_process").execFileSync("touch", [process.env.RSN_MARKER]) }',
    'hints: []',
    ''
  ].join('\n')
}

function writeSample (fixture: string): void {
  const fixesDir = path.join(fixture, 'data/static/codefixes')
  fs.mkdirSync(fixesDir, { recursive: true })
  fs.mkdirSync(path.join(fixture, 'rsn'), { recursive: true })
  fs.writeFileSync(path.join(fixesDir, 'probe_1.txt'), 'sample\n')
  fs.writeFileSync(path.join(fixesDir, 'probe.info.yml'), infoThatRunsTouch())
  fs.writeFileSync(path.join(fixture, 'rsn/cache.json'), '{}\n')
}

function runConsistencyCheck (fixture: string, marker: string): Promise<void> {
  const tsx = path.join(repoRoot, 'node_modules/tsx/dist/cli.mjs')
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [tsx, path.join(repoRoot, 'rsn/rsn.ts')], {
      cwd: fixture,
      env: {
        ...process.env,
        RSN_MARKER: marker,
        SUPPRESS_NO_CONFIG_WARNING: '1'
      }
    })
    child.on('error', reject)
    child.on('exit', () => { resolve() })
  })
}

void describe('codefix info yaml', () => {
  void it('does not run a command from an uncached info file during the coding-challenge consistency check', async () => {
    const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'rsn-yaml-'))
    const marker = path.join(fixture, 'command-ran')
    try {
      writeSample(fixture)
      await runConsistencyCheck(fixture, marker)
      assert.equal(fs.existsSync(marker), false)
    } finally {
      fs.rmSync(fixture, { recursive: true, force: true })
    }
  })

  void it('does not run a command from an info file when a fix verdict reads that file', async () => {
    const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'rsn-yaml-'))
    const marker = path.join(fixture, 'command-ran')
    const previous = process.cwd()
    try {
      writeSample(fixture)
      process.chdir(fixture)
      process.env.RSN_MARKER = marker
      const response: { statusCode?: number, body?: unknown } = {}
      const res = {
        status (code: number) {
          response.statusCode = code
          return this
        },
        json (payload: unknown) {
          response.body = payload
        },
        __ (text: string) {
          return text
        }
      }
      await checkCorrectFix()(
        { body: { key: 'probe', selectedFix: 0 } } as never,
        res as never,
        () => {}
      )
      assert.equal(fs.existsSync(marker), false)
    } finally {
      process.chdir(previous)
      delete process.env.RSN_MARKER
      fs.rmSync(fixture, { recursive: true, force: true })
    }
  })
})
