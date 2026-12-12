/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { spawn } from 'node:child_process'
import path from 'node:path'
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'

const repoRoot = path.resolve(import.meta.dirname, '../..')
const probe = path.join(repoRoot, 'test/api/helpers/where-exit-probe.ts')

// Both strings stay inside the route truncation limits (40 and 60) and are
// expressions, so MarsDB's "return " prefix still invokes them.
const reviewExitPayload = 'process.exit(1)'
const orderExitPayload = "'+process.exit(1)+'"

interface ProbeResult {
  code: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
}

function runProbe (kind: string, payload: string): Promise<ProbeResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [
      '--import', './test/api/helpers/test-env.mjs',
      '--import', 'tsx',
      probe,
      kind,
      payload
    ], {
      cwd: repoRoot,
      env: { ...process.env, NODE_ENV: 'test' }
    })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk: string) => { stdout += chunk })
    child.stderr.on('data', (chunk: string) => { stderr += chunk })
    child.on('error', reject)
    child.on('close', (code, signal) => {
      resolve({ code, signal, stdout, stderr })
    })
  })
}

function assertProbeSurvived (result: ProbeResult) {
  assert.equal(
    result.code,
    0,
    `probe exited ${String(result.code)} signal ${String(result.signal)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`
  )
  assert.match(result.stdout, /BENIGN_OK/)
  assert.match(result.stdout, /SURVIVED/)
}

void describe('JavaScript where-operator process termination', () => {
  void it('does not stop the process when a review id is a short exit expression', async () => {
    assert.ok(reviewExitPayload.length <= 40)
    const result = await runProbe('reviews', reviewExitPayload)
    assertProbeSurvived(result)
  })

  void it('does not stop the process when an order id breaks out of the where string', async () => {
    assert.ok(orderExitPayload.length <= 60)
    const result = await runProbe('orders', orderExitPayload)
    assertProbeSurvived(result)
  })
})
