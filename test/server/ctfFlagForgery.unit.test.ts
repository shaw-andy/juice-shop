/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import path from 'node:path'

const OPERATOR_KEY = 'operator-supplied-ctf-key-placeholder'

interface ProbeResult {
  mode: string
  shippedKeyPresent: boolean
  challengeCount: number
  acceptedByScoreboard: number
  notificationAccepted: boolean
  repeatNotificationAccepted: boolean
  webhookAccepted: boolean
  notificationMatchesIssued: boolean
  repeatMatchesIssued: boolean
  webhookMatchesIssued: boolean
  operatorKeyAccepted: boolean
  committedKeyAcceptedForOperator: boolean
}

function runProbe (mode: 'unset' | 'empty' | 'operator'): ProbeResult {
  const env = { ...process.env }
  if (mode === 'unset') {
    delete env.CTF_KEY
  } else if (mode === 'empty') {
    env.CTF_KEY = ''
  } else {
    env.CTF_KEY = OPERATOR_KEY
  }
  const probe = path.resolve(__dirname, 'helpers/ctfFlagForgeryProbe.ts')
  const result = spawnSync(process.execPath, [
    '--import', './test/server/helpers/test-env.mjs',
    '--import', 'tsx',
    probe,
    mode
  ], {
    cwd: path.resolve(__dirname, '../..'),
    env,
    encoding: 'utf8'
  })
  if (result.status !== 0) {
    assert.fail(`ctf flag probe (${mode}) exited ${result.status}: ${result.stderr}`)
  }
  const line = result.stdout.trim().split('\n').filter((entry) => entry.startsWith('{')).at(-1)
  if (line == null) {
    assert.fail(`ctf flag probe (${mode}) produced no result`)
  }
  return JSON.parse(line) as ProbeResult
}

function assertNotForgeableFromShippedKey (mode: 'unset' | 'empty'): void {
  const report = runProbe(mode)
  assert.ok(report.challengeCount > 0)
  assert.equal(report.notificationMatchesIssued, true)
  assert.equal(report.repeatMatchesIssued, true)
  assert.equal(report.webhookMatchesIssued, true)
  if (!report.shippedKeyPresent) {
    return
  }
  assert.equal(
    report.acceptedByScoreboard,
    0,
    `scoreboard flags for ${report.acceptedByScoreboard} of ${report.challengeCount} public challenge names match HMAC-SHA1 with the key file shipped in the repository when CTF_KEY is ${mode}`
  )
  assert.equal(report.notificationAccepted, false)
  assert.equal(report.repeatNotificationAccepted, false)
  assert.equal(report.webhookAccepted, false)
}

void describe('ctf flag forgery from the shipped key file', () => {
  void it('does not issue forgeable flags when CTF_KEY is unset', () => {
    assertNotForgeableFromShippedKey('unset')
  })

  void it('does not issue forgeable flags when CTF_KEY is empty', () => {
    assertNotForgeableFromShippedKey('empty')
  })

  void it('issues flags for an operator-supplied CTF_KEY instead of the shipped key file', () => {
    const report = runProbe('operator')
    assert.equal(report.operatorKeyAccepted, true)
    assert.equal(report.committedKeyAcceptedForOperator, false)
    assert.equal(report.notificationMatchesIssued, true)
    assert.equal(report.webhookMatchesIssued, true)
  })
})
