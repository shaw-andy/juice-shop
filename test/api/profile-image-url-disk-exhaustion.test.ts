/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import { type AddressInfo } from 'node:net'
import { type ServerResponse } from 'node:http'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { register, login } from './helpers/auth'

const UPLOAD_DIR = path.resolve('frontend/dist/frontend/assets/public/images/uploads')
// Multipart uploads already stop at 200000 bytes (server.ts). A profile-image
// response may stop at that limit or a modestly larger one. It must not accept
// the multi-megabyte body used below.
const MAX_PROFILE_IMAGE_BYTES = 1024 * 1024
const OVERSIZED_BODY_BYTES = 4 * 1024 * 1024
const CHUNK_BYTES = 16 * 1024

let app: Express
let server: http.Server
let port: number
const transfers = new Map<string, Transfer>()

interface Transfer {
  bytesQueued: number
}

function serveBody (res: ServerResponse, total: number, headers: Record<string, string>): Transfer {
  const transfer: Transfer = { bytesQueued: 0 }
  let stopped = false
  res.on('close', () => {
    stopped = true
  })
  res.writeHead(200, headers)
  const chunk = Buffer.alloc(CHUNK_BYTES, 0x61)
  const write = (): void => {
    try {
      while (transfer.bytesQueued < total) {
        if (stopped) return
        const remaining = total - transfer.bytesQueued
        const piece = remaining < chunk.length ? chunk.subarray(0, remaining) : chunk
        const ok = res.write(piece)
        transfer.bytesQueued += piece.length
        if (!ok) {
          res.once('drain', write)
          return
        }
      }
      if (!stopped && !res.writableEnded) res.end()
    } catch {
      stopped = true
    }
  }
  write()
  return transfer
}

function userUploadFiles (userId: number): string[] {
  if (!fs.existsSync(UPLOAD_DIR)) return []
  return fs.readdirSync(UPLOAD_DIR)
    .filter((name) => name.startsWith(`${userId}.`))
    .map((name) => path.join(UPLOAD_DIR, name))
}

function largestUserUpload (userId: number): number {
  let largest = 0
  for (const file of userUploadFiles(userId)) {
    try {
      const size = fs.statSync(file).size
      if (size > largest) largest = size
    } catch {
      // A fix may delete a partial file between the listing and the stat.
    }
  }
  return largest
}

function removeUserUploads (userId: number): void {
  for (const file of userUploadFiles(userId)) {
    fs.rmSync(file, { force: true })
  }
}

async function openCustomer (): Promise<{ token: string, userId: number }> {
  const email = `profile-image-${Date.now()}-${Math.random().toString(16).slice(2)}@example.test`
  const password = 'placeholder-password'
  const registered = await register(app, { email, password })
  const userId = registered.body?.data?.id
  assert.equal(typeof userId, 'number')
  const authentication = await login(app, { email, password })
  assert.equal(typeof authentication?.token, 'string')
  return { token: authentication.token, userId }
}

function trackPeak (userId: number): { stop: () => number } {
  let peak = 0
  let stopped = false
  const sample = (): void => {
    peak = Math.max(peak, largestUserUpload(userId))
  }
  const timer = setInterval(sample, 5)
  return {
    stop: () => {
      if (!stopped) {
        stopped = true
        clearInterval(timer)
        sample()
      }
      return peak
    }
  }
}

async function linkProfileImage (token: string, imageUrl: string) {
  return await request(app)
    .post('/profile/image/url')
    .set('Cookie', `token=${token}`)
    .type('form')
    .send({ imageUrl })
    .redirects(0)
}

function assertDownloadStayedBounded (userId: number, pathname: string, peak: number): void {
  const transfer = transfers.get(pathname)
  assert.ok(transfer, 'the profile image URL was not fetched')
  const retained = largestUserUpload(userId)
  const bounded = transfer.bytesQueued <= MAX_PROFILE_IMAGE_BYTES &&
    peak <= MAX_PROFILE_IMAGE_BYTES &&
    retained <= MAX_PROFILE_IMAGE_BYTES
  assert.ok(
    bounded,
    `profile image download accepted ${transfer.bytesQueued} bytes, peaked at ${peak} bytes on disk, and left ${retained} bytes from a ${OVERSIZED_BODY_BYTES}-byte response`
  )
}

before(async () => {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true })
  const result = await createTestApp()
  app = result.app

  server = http.createServer((req, res) => {
    const pathname = req.url?.split('?')[0] ?? '/'
    if (pathname.startsWith('/oversized-declared-')) {
      transfers.set(pathname, serveBody(res, OVERSIZED_BODY_BYTES, {
        'Content-Type': 'image/jpeg',
        'Content-Length': String(OVERSIZED_BODY_BYTES)
      }))
      return
    }
    if (pathname.startsWith('/oversized-chunked-')) {
      transfers.set(pathname, serveBody(res, OVERSIZED_BODY_BYTES, {
        'Content-Type': 'image/jpeg'
      }))
      return
    }
    res.writeHead(404)
    res.end()
  })
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve) })
  port = (server.address() as AddressInfo).port
}, { timeout: 60000 })

after(async () => {
  server.closeAllConnections()
  await new Promise<void>((resolve, reject) => {
    server.close((err) => { err != null ? reject(err) : resolve() })
  })
})

void describe('POST /profile/image/url disk exhaustion', { concurrency: false }, () => {
  void it('does not store or keep reading an image whose Content-Length exceeds a profile picture', async () => {
    const { token, userId } = await openCustomer()
    const pathname = `/oversized-declared-${userId}.jpg`
    const peak = trackPeak(userId)
    try {
      await linkProfileImage(token, `http://127.0.0.1:${port}${pathname}`)
      assertDownloadStayedBounded(userId, pathname, peak.stop())
    } finally {
      peak.stop()
      removeUserUploads(userId)
    }
  }, { timeout: 20000 })

  void it('does not store or keep reading an image response with no Content-Length', async () => {
    const { token, userId } = await openCustomer()
    const pathname = `/oversized-chunked-${userId}.jpg`
    const peak = trackPeak(userId)
    try {
      await linkProfileImage(token, `http://127.0.0.1:${port}${pathname}`)
      assertDownloadStayedBounded(userId, pathname, peak.stop())
    } finally {
      peak.stop()
      removeUserUploads(userId)
    }
  }, { timeout: 20000 })
})
