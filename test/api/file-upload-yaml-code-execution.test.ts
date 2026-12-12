/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * These tests fail while a complaint upload can run JavaScript from the
 * uploaded document in the shop process. They pass once that parse no longer
 * runs host code.
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import { challenges } from '../../data/datacache'
import * as utils from '../../lib/utils'
import { createTestApp } from './helpers/setup'

const markerEnv = 'COMPLAINT_UPLOAD_CODE_MARKER'

let app: Express
const markers: string[] = []

function complaintDocument (): Buffer {
  // js-yaml constructs this with the host Function constructor. JSON.stringify
  // then calls toJSON. The body uses the shop process, not a sandbox global.
  const body = [
    'toJSON: !!js/function >',
    '  function () {',
    '    const fs = process.getBuiltinModule("fs")',
    '    const childProcess = process.getBuiltinModule("child_process")',
    '    if (typeof childProcess.execSync !== "function") {',
    '      throw new Error("command execution is not available")',
    '    }',
    `    fs.writeFileSync(process.env.${markerEnv}, String(process.pid))`,
    '    return "complaint"',
    '  }'
  ].join('\n')
  return Buffer.from(body)
}

function markerFor (name: string): string {
  const marker = path.join(os.tmpdir(), `complaint-upload-${name}-${process.pid}`)
  markers.push(marker)
  fs.rmSync(marker, { force: true })
  process.env[markerEnv] = marker
  return marker
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

after(() => {
  delete process.env[markerEnv]
  for (const marker of markers) {
    fs.rmSync(marker, { force: true })
  }
})

void describe('POST /file-upload YAML code execution', () => {
  for (const filename of ['complaint.yml', 'complaint.yaml']) {
    void it(`unauthenticated ${filename} upload does not run JavaScript from the document`, async () => {
      const marker = markerFor(filename.replace('.', '-'))
      const res = await request(app)
        .post('/file-upload')
        .attach('file', complaintDocument(), filename)

      assert.equal(
        fs.existsSync(marker),
        false,
        `${filename} upload ran code in the shop process before the response finished (status ${res.status})`
      )
    })
  }

  void it('enabled deprecated-interface challenge still does not run uploaded JavaScript', async () => {
    // datacreator stores disabledEnv as null when safety mode leaves this challenge on.
    challenges.deprecatedInterfaceChallenge.disabledEnv = null
    assert.equal(utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge), true)

    const marker = markerFor('enabled-challenge')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', complaintDocument(), 'complaint.yml')

    assert.equal(
      fs.existsSync(marker),
      false,
      `enabled challenge still ran uploaded JavaScript before the response finished (status ${res.status})`
    )
  })
})
