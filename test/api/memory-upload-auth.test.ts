/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express

const uploadDir = path.resolve('frontend/dist/frontend/assets/public/images/uploads')
const markerPrefix = 'unauth-marker-'

before(async () => {
  fs.mkdirSync(uploadDir, { recursive: true })
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

after(() => {
  for (const name of fs.readdirSync(uploadDir)) {
    if (name.startsWith(markerPrefix)) {
      fs.unlinkSync(path.join(uploadDir, name))
    }
  }
})

function filesNamedWith (marker: string): string[] {
  return fs.readdirSync(uploadDir).filter((name) => name.includes(marker))
}

function removeMarkerFiles (marker: string) {
  for (const name of filesNamedWith(marker)) {
    fs.unlinkSync(path.join(uploadDir, name))
  }
}

async function assertRejectedUploadIsNotPublic (contentType: string, headers?: Record<string, string>) {
  const marker = markerPrefix + contentType.replace(/[^a-z]+/g, '') + '-' + crypto.randomBytes(8).toString('hex')
  let req = request(app).post('/rest/memories')
  if (headers != null) {
    req = req.set(headers)
  }
  const res = await req
    .attach('image', Buffer.from(marker), { filename: marker, contentType })
    .field('caption', marker)
  const leaked = filesNamedWith(marker)
  try {
    assert.equal(res.status, 401)
    for (const name of leaked) {
      const fetched = await request(app).get('/assets/public/images/uploads/' + encodeURIComponent(name))
      const body = Buffer.isBuffer(fetched.body) ? fetched.body.toString('utf8') : String(fetched.text ?? '')
      const servedType = String(fetched.headers['content-type'] ?? '')
      assert.equal(
        fetched.status,
        404,
        `upload without a logged-in session was stored and fetched from /assets/public/images/uploads/${name} as ${servedType}; body contained marker: ${body.includes(marker)}`
      )
    }
    assert.deepEqual(leaked, [])
  } finally {
    removeMarkerFiles(marker)
  }
}

void describe('POST /rest/memories disk write before login', () => {
  void it('does not keep or serve an image/png upload that has no session', async () => {
    await assertRejectedUploadIsNotPublic('image/png')
  })

  void it('does not keep or serve an image/jpeg upload that has no session', async () => {
    await assertRejectedUploadIsNotPublic('image/jpeg')
  })

  void it('does not keep or serve an image/jpg upload that has no session', async () => {
    await assertRejectedUploadIsNotPublic('image/jpg')
  })

  void it('does not keep or serve an image upload presented with an unknown bearer token', async () => {
    await assertRejectedUploadIsNotPublic('image/png', { Authorization: 'Bearer not-a-session' })
  })

  void it('does not store a part whose content type is not an accepted image type', async () => {
    const marker = markerPrefix + 'gif-' + crypto.randomBytes(8).toString('hex')
    const res = await request(app)
      .post('/rest/memories')
      .attach('image', Buffer.from(marker), { filename: marker, contentType: 'image/gif' })
      .field('caption', marker)
    const leaked = filesNamedWith(marker)
    try {
      assert.notEqual(res.status, 200)
      assert.deepEqual(leaked, [])
    } finally {
      removeMarkerFiles(marker)
    }
  })
})
