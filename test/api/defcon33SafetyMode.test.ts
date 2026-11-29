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

const repoRoot = path.resolve(__dirname, '../..')

interface ChallengeState {
  enabled: boolean
  disabledEnv: string | null
}

interface ProbeResult {
  error?: string
  applicationName?: string
  safetyMode?: string
  isHeroku?: boolean
  isDocker?: boolean
  challenges?: Record<string, ChallengeState>
  zipStatus?: number
  zipWritten?: boolean
  xmlStatus?: number
  xmlLeakedMarker?: boolean
  yamlStatus?: number
  yamlEchoedMarker?: boolean
  b2bStatus?: number
  b2bEvaluated?: boolean
  profileStatus?: number
  evalFileWritten?: boolean
  reviewStatus?: number
  reviewElapsedMs?: number
  trackStatus?: number
  trackElapsedMs?: number
}

function runProbe (nodeEnv: string): Promise<ProbeResult> {
  const outputPath = path.join(os.tmpdir(), `defcon33-safety-${nodeEnv}-${process.pid}.json`)
  fs.rmSync(outputPath, { force: true })
  const child = spawn(process.execPath, ['--import', 'tsx', path.join(repoRoot, 'test/api/helpers/defcon33SafetyProbe.ts'), outputPath], {
    cwd: repoRoot,
    env: {
      ...process.env,
      NODE_ENV: nodeEnv,
      NODE_CONFIG_ENV: nodeEnv,
      HEROKU: '1',
      PORT: '34567'
    }
  })
  let stderr = ''
  child.stderr.on('data', (chunk: Buffer) => {
    stderr += chunk.toString()
  })
  return new Promise((resolve, reject) => {
    child.on('close', (code) => {
      if (!fs.existsSync(outputPath)) {
        reject(new Error(`probe exited ${code} without a result\n${stderr.slice(-4000)}`))
        return
      }
      const result = JSON.parse(fs.readFileSync(outputPath, 'utf8')) as ProbeResult
      fs.rmSync(outputPath, { force: true })
      if (result.error) {
        reject(new Error(result.error))
        return
      }
      resolve(result)
    })
  })
}

void describe('DEF CON 33 preset on a Heroku-like process', () => {
  void it('keeps safety-gated file and code handlers from running', async () => {
    const result = await runProbe('defcon33')

    assert.equal(result.applicationName, 'DEF CON 33 Merch Store')
    assert.equal(result.isHeroku, true)

    assert.equal(result.challenges?.fileWriteChallenge.enabled, false, 'file write challenge')
    assert.equal(result.zipWritten, false, 'zip upload wrote a file outside the complaints directory')

    assert.equal(result.challenges?.deprecatedInterfaceChallenge.enabled, false, 'deprecated interface challenge')
    assert.equal(result.xmlLeakedMarker, false, 'xml upload expanded an external entity')
    assert.equal(result.yamlEchoedMarker, false, 'yaml upload parsed the complaint')

    assert.equal(result.challenges?.rceChallenge.enabled, false, 'rce challenge')
    assert.equal(result.challenges?.rceOccupyChallenge.enabled, false, 'rce occupy challenge')
    assert.equal(result.b2bEvaluated, false, 'order line data was evaluated')
    assert.equal(result.b2bStatus, 200, 'order line data was evaluated')

    assert.equal(result.challenges?.usernameXssChallenge.enabled, false, 'profile code execution challenge')
    assert.equal(result.evalFileWritten, false, 'profile username was evaluated')

    assert.equal(result.challenges?.noSqlCommandChallenge.enabled, false, 'nosql review challenge')
    assert.ok((result.reviewElapsedMs ?? Number.MAX_SAFE_INTEGER) < 1500, 'review id was evaluated')

    assert.equal(result.challenges?.reflectedXssChallenge.enabled, false, 'order tracking challenge')
    assert.ok((result.trackElapsedMs ?? Number.MAX_SAFE_INTEGER) < 1500, 'order id was evaluated')
  }, { timeout: 180000 })
})
