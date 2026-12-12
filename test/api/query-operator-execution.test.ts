/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

const shellMarker = path.join(process.cwd(), 'z9')
const unlinkMarker = path.join(process.cwd(), 'y9')

async function markerAppears (file: string, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (fs.existsSync(file)) return true
    await new Promise((resolve) => { setTimeout(resolve, 50) })
  }
  return fs.existsSync(file)
}

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

after(() => {
  fs.rmSync(shellMarker, { force: true })
  fs.rmSync(unlinkMarker, { force: true })
})

void describe('GET /rest/track-order/:id', () => {
  void it('does not start a shell command from the order id', async () => {
    fs.rmSync(shellMarker, { force: true })
    const id = '+process.getBuiltinModule("child_process").exec("id>z9")+'
    const quotedId = `'${id}'`
    assert.ok(quotedId.length <= 60)

    await request(app).get('/rest/track-order/' + encodeURIComponent(quotedId))

    const started = await markerAppears(shellMarker, 2000)
    assert.equal(started, false)
  })
})

void describe('GET /rest/products/:id/reviews', () => {
  void it('does not delete a file from the product id', async () => {
    fs.writeFileSync(unlinkMarker, 'marker')
    const id = 'process.binding(\'fs\').unlink(\'y9\')'
    assert.ok(id.length <= 40)

    const pending = request(app).get('/rest/products/' + encodeURIComponent(id) + '/reviews')
    pending.catch(() => {})
    await Promise.race([
      pending,
      new Promise((resolve) => { setTimeout(resolve, 1000) })
    ])

    assert.equal(fs.existsSync(unlinkMarker), true)
  })
})
