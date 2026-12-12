/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import fs from 'node:fs'
import path from 'node:path'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const UPLOAD_DIR = path.resolve('frontend/dist/frontend/assets/public/images/uploads')
// Same cap as uploadToMemory for complaint uploads in server.ts.
const MAX_UPLOAD_BYTES = 200000
const PROBE_PREFIX = 'photo-wall-limit-probe'

let app: Express
let token: string

interface UploadTrace {
  path: string
  bytesWritten: number
}

function probeFiles (): string[] {
  return fs.readdirSync(UPLOAD_DIR).filter((name) => name.startsWith(PROBE_PREFIX))
}

function removeProbeFiles () {
  for (const name of probeFiles()) {
    fs.unlinkSync(path.join(UPLOAD_DIR, name))
  }
}

function isProbePath (filePath: fs.PathLike): boolean {
  return path.basename(filePath.toString()).startsWith(PROBE_PREFIX)
}

function traceUploadWrites (): { traces: UploadTrace[], restore: () => void } {
  const traces: UploadTrace[] = []
  const originalCreateWriteStream = fs.createWriteStream
  const patched = ((filePath: fs.PathLike, options?: BufferEncoding | fs.WriteStreamOptions) => {
    const stream = originalCreateWriteStream(filePath, options)
    if (isProbePath(filePath)) {
      const trace: UploadTrace = { path: path.resolve(filePath.toString()), bytesWritten: 0 }
      traces.push(trace)
      const capture = () => { trace.bytesWritten = stream.bytesWritten }
      stream.on('finish', capture)
      stream.on('close', capture)
    }
    return stream
  }) as typeof fs.createWriteStream
  fs.createWriteStream = patched
  return {
    traces,
    restore () { fs.createWriteStream = originalCreateWriteStream }
  }
}

async function postMemory (body: Buffer, contentType: string, authorization?: string) {
  const extension = contentType === 'image/png' ? 'png' : 'jpg'
  let pending = request(app)
    .post('/rest/memories')
  if (authorization !== undefined) {
    pending = pending.set('Authorization', 'Bearer ' + authorization)
  }
  return await pending
    .attach('image', body, { filename: `${PROBE_PREFIX}.${extension}`, contentType })
    .field('caption', 'limit probe')
}

before(async () => {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true })
  const result = await createTestApp()
  app = result.app
  const email = `photo-wall-limit@${config.get<string>('application.domain')}`
  const password = 'placeholder'
  await register(app, { email, password })
  const authentication = await login(app, { email, password })
  token = authentication.token
}, { timeout: 60000 })

after(() => {
  removeProbeFiles()
})

void describe('POST /rest/memories upload limits', () => {
  void it('stores a small authenticated image', async () => {
    const body = Buffer.alloc(1024, 7)
    const res = await postMemory(body, 'image/png', token)
    const stored = probeFiles()
    assert.equal(res.status, 200)
    assert.equal(stored.length, 1)
    assert.equal(fs.statSync(path.join(UPLOAD_DIR, stored[0])).size, body.length)
    removeProbeFiles()
  })

  for (const contentType of ['image/png', 'image/jpeg', 'image/jpg']) {
    void it(`does not write a ${contentType} part when the caller is not logged in`, async () => {
      const body = Buffer.alloc(1024, 3)
      const watcherNames: string[] = []
      const watcher = fs.watch(UPLOAD_DIR, (_event, filename) => {
        if (filename?.startsWith(PROBE_PREFIX)) watcherNames.push(filename)
      })
      const trace = traceUploadWrites()
      try {
        const res = await postMemory(body, contentType)
        await new Promise((resolve) => setImmediate(resolve))
        assert.equal(res.status, 401)
        assert.deepEqual(probeFiles(), [])
        assert.deepEqual(trace.traces, [])
        assert.deepEqual(watcherNames, [])
      } finally {
        watcher.close()
        trace.restore()
        removeProbeFiles()
      }
    })
  }

  for (const contentType of ['image/png', 'image/jpeg']) {
    void it(`refuses a ${contentType} part larger than ${MAX_UPLOAD_BYTES} bytes before it is kept`, async () => {
      const body = Buffer.alloc(MAX_UPLOAD_BYTES + 1, 9)
      const trace = traceUploadWrites()
      try {
        const res = await postMemory(body, contentType)
        await new Promise((resolve) => setImmediate(resolve))
        for (const opened of trace.traces) {
          assert.ok(
            opened.bytesWritten <= MAX_UPLOAD_BYTES,
            `${opened.path} wrote ${opened.bytesWritten} bytes`
          )
        }
        assert.ok(res.status >= 400, `expected refusal, got ${res.status}`)
        assert.deepEqual(probeFiles(), [], `files left on disk: ${probeFiles().join(', ')}`)
      } finally {
        trace.restore()
        removeProbeFiles()
      }
    })

    void it(`refuses an authenticated ${contentType} part larger than ${MAX_UPLOAD_BYTES} bytes before it is kept`, async () => {
      const body = Buffer.alloc(MAX_UPLOAD_BYTES + 1, 9)
      const trace = traceUploadWrites()
      try {
        const res = await postMemory(body, contentType, token)
        await new Promise((resolve) => setImmediate(resolve))
        for (const opened of trace.traces) {
          assert.ok(
            opened.bytesWritten <= MAX_UPLOAD_BYTES,
            `${opened.path} wrote ${opened.bytesWritten} bytes`
          )
        }
        assert.ok(res.status >= 400, `expected refusal, got ${res.status}`)
        assert.deepEqual(probeFiles(), [], `files left on disk: ${probeFiles().join(', ')}`)
      } finally {
        trace.restore()
        removeProbeFiles()
      }
    })
  }
})
