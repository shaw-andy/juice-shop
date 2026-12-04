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

const lateChallengeKeys = [
  'weakPasswordChallenge',
  'adminSectionChallenge',
  'localXssChallenge',
  'tokenSaleChallenge',
  'vulnerableDockerImageChallenge',
  'iacLeakedKeyChallenge'
]

const variants = [
  'product-name',
  'product-description',
  'product-image',
  'hint-text'
]

function copyTree (from: string, to: string) {
  fs.cpSync(from, to, {
    recursive: true,
    filter: (src) => !src.includes('juiceshop.sqlite')
  })
}

function makeWorkdir () {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'snippet-poison-'))
  const realTrees = new Set(['data', 'frontend', 'routes', 'lib', 'models', 'infrastructure', 'server.ts'])
  for (const entry of fs.readdirSync(process.cwd())) {
    if (realTrees.has(entry)) continue
    fs.symlinkSync(path.join(process.cwd(), entry), path.join(dir, entry))
  }
  for (const entry of ['routes', 'lib', 'models', 'infrastructure', 'data', 'server.ts']) {
    copyTree(path.join(process.cwd(), entry), path.join(dir, entry))
  }
  fs.mkdirSync(path.join(dir, 'frontend'))
  copyTree(path.join(process.cwd(), 'frontend', 'src'), path.join(dir, 'frontend', 'src'))
  fs.symlinkSync(path.join(process.cwd(), 'frontend', 'dist'), path.join(dir, 'frontend', 'dist'))
  return dir
}

function runChild (cwd: string, args: string[]) {
  return awaitable(cwd, args)
}

function awaitable (cwd: string, args: string[]) {
  const childPath = path.resolve('test/api/helpers/snippetCachePoisonChild.ts')
  return new Promise<{ code: number | null, stdout: string, stderr: string }>((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', childPath, ...args], {
      cwd,
      env: { ...process.env, NODE_ENV: 'test' }
    })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
    }, 45000)
    child.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString() })
    child.stderr.on('data', (chunk: Buffer) => { stderr += chunk.toString() })
    child.on('error', (err) => {
      clearTimeout(timer)
      reject(err)
    })
    child.on('close', (code) => {
      clearTimeout(timer)
      resolve({ code, stdout, stderr })
    })
  })
}

function resultFrom (output: string) {
  const line = output.split('\n').find((entry) => entry.startsWith('SNIPPET_POISON_RESULT '))
  assert.ok(line, 'child did not report a result')
  return JSON.parse(line.slice('SNIPPET_POISON_RESULT '.length)) as {
    status?: number
    stored?: boolean
    snippets?: Record<string, { status: number, hasSnippet: boolean }>
  }
}

void describe('poisoned snippet marker in the shop database', () => {
  for (const variant of variants) {
    void it('still serves coding challenges loaded after the database on the next start (' + variant + ')', async () => {
      const dir = makeWorkdir()
      try {
        const poisoned = await runChild(dir, ['poison', variant])
        assert.equal(poisoned.code, 0, poisoned.stderr + '\n' + poisoned.stdout)
        const poison = resultFrom(poisoned.stdout)
        assert.ok(poison.status === 200 || poison.status === 201, 'write was not accepted: ' + poison.status)
        assert.equal(poison.stored, true)

        const restarted = await runChild(dir, ['restart'])
        assert.equal(restarted.code, 0, restarted.stderr + '\n' + restarted.stdout)
        const snippets = resultFrom(restarted.stdout).snippets ?? {}
        assert.equal(snippets.loginAdminChallenge?.status, 200)
        assert.equal(snippets.loginAdminChallenge?.hasSnippet, true)
        for (const key of lateChallengeKeys) {
          assert.equal(snippets[key]?.status, 200, key)
          assert.equal(snippets[key]?.hasSnippet, true, key)
        }
      } finally {
        fs.rmSync(dir, { recursive: true, force: true })
      }
    }, { timeout: 90000 })
  }
})
