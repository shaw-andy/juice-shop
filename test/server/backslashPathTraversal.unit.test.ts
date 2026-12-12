/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, mock, before, after } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import path from 'node:path'
import express from 'express'
import { servePublicFiles } from '../../routes/fileServer'
import { serveKeyFiles } from '../../routes/keyServer'
import { serveLogFiles } from '../../routes/logfileServer'
import { serveQuarantineFiles } from '../../routes/quarantineServer'

// send@0.19.2 rejects ".." before opening a file. See SendStream.prototype.pipe.
const UP_PATH_REGEXP = /(?:^|[\\/])\.\.(?:[\\/]|$)/

const handlers = [
  {
    label: 'encryption key download',
    mount: '/encryptionkeys/:file',
    handler: serveKeyFiles,
    dir: 'encryptionkeys',
    safe: 'allowed.txt',
    escaping: ['..\\outside\\marker.txt', '\\outside\\marker.txt']
  },
  {
    label: 'log download',
    mount: '/support/logs/:file',
    handler: serveLogFiles,
    dir: 'logs',
    safe: 'allowed.txt',
    escaping: ['..\\outside\\marker.txt', '\\outside\\marker.txt']
  },
  {
    label: 'quarantine download',
    mount: '/ftp/quarantine/:file',
    handler: serveQuarantineFiles,
    dir: 'ftp/quarantine',
    safe: 'allowed.txt',
    escaping: ['..\\outside\\marker.txt', '\\outside\\marker.txt']
  },
  {
    label: 'ftp download',
    mount: '/ftp/:file',
    handler: servePublicFiles,
    dir: 'ftp',
    safe: 'allowed.pdf',
    escaping: ['..\\outside\\marker.pdf', '\\outside\\marker.pdf', '..\\outside\\notes.md']
  }
]

function invoke (handler: () => (req: any, res: any, next: any) => void, file: string) {
  const req = { params: { file }, query: {} }
  const res = { sendFile: mock.fn(), status: mock.fn() }
  const next = mock.fn()
  handler()(req, res, next)
  return { res, next }
}

// On win32, path.resolve is path.win32.resolve (node lib/path.js). send then
// encodeURI/decodeURIComponent's that absolute path and opens it when ".." is
// already gone and no root is set (send@0.19.2 pipe).
function windowsPathHandedToSend (dir: string, file: string, sent: string): string {
  if (sent === path.resolve(dir, file) || sent === path.posix.resolve(dir, file)) {
    return path.win32.resolve(dir, file)
  }
  return sent
}

function sendOpenOnWindows (handed: string, rootOption?: string): { rejected: boolean, opened?: string } {
  let decoded: string
  try {
    decoded = decodeURIComponent(encodeURI(handed))
  } catch {
    return { rejected: true }
  }
  if (decoded.includes('\0')) return { rejected: true }
  if (rootOption != null) {
    const root = path.win32.resolve(rootOption)
    if (decoded) decoded = path.win32.normalize('.' + path.win32.sep + decoded)
    if (UP_PATH_REGEXP.test(decoded)) return { rejected: true }
    return { rejected: false, opened: path.win32.normalize(path.win32.join(root, decoded)) }
  }
  if (UP_PATH_REGEXP.test(decoded)) return { rejected: true }
  return { rejected: false, opened: path.win32.resolve(path.win32.normalize(decoded)) }
}

function assertSendStaysInDirectory (dir: string, file: string, res: { sendFile: any }) {
  if (res.sendFile.mock.calls.length === 0) return
  const sent = res.sendFile.mock.calls[0].arguments[0]
  const options = res.sendFile.mock.calls[0].arguments[1]
  const rootOption = options && typeof options === 'object' ? options.root : undefined
  const handed = windowsPathHandedToSend(dir, file, sent)
  const opened = sendOpenOnWindows(handed, rootOption)
  if (opened.rejected || opened.opened == null) return
  const root = path.win32.resolve(dir)
  const target = opened.opened
  const inside = target.toLowerCase() === root.toLowerCase() || target.toLowerCase().startsWith(root.toLowerCase() + '\\')
  assert.equal(inside, true, `send would open ${target} outside ${root}`)
}

function assertRejected (label: string, handler: () => (req: any, res: any, next: any) => void, dir: string, file: string) {
  const { res, next } = invoke(handler, file)
  assertSendStaysInDirectory(dir, file, res)
  assert.equal(res.sendFile.mock.calls.length, 0, `${label} called sendFile for ${file}`)
  assert.equal(res.status.mock.calls[0]?.arguments[0], 403)
  assert.equal(next.mock.calls.length, 1)
  assert.ok(next.mock.calls[0].arguments[0] instanceof Error)
}

void describe('backslash path traversal in public file downloads', () => {
  for (const entry of handlers) {
    for (const file of entry.escaping) {
      void it(`${entry.label} refuses ${JSON.stringify(file)} before sending a file`, () => {
        assertRejected(entry.label, entry.handler, entry.dir, file)
      })
    }

    void it(`${entry.label} still sends a single-segment name from its directory`, () => {
      const file = entry.safe
      const { res, next } = invoke(entry.handler, file)
      assert.equal(res.sendFile.mock.calls.length, 1)
      assert.equal(next.mock.calls.length, 0)
      assertSendStaysInDirectory(entry.dir, file, res)
      const sent = res.sendFile.mock.calls[0].arguments[0]
      assert.equal(path.basename(sent), file)
    })
  }
})

void describe('backslash names on the public download routes', () => {
  let server: http.Server
  let base: string

  before(async () => {
    const app = express()
    app.use((req, _res, next) => {
      req.url = req.url.replace(/[/]+/g, '/')
      next()
    })
    for (const entry of handlers) {
      app.use(entry.mount, entry.handler())
    }
    app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      const fromError = Number(err.status || err.statusCode)
      const code = fromError || (res.statusCode >= 400 ? res.statusCode : 500)
      res.status(code).type('text').send(String(err.message || err))
    })
    server = await new Promise<http.Server>((resolve) => {
      const listening = app.listen(0, '127.0.0.1', () => resolve(listening))
    })
    const address = server.address()
    if (address == null || typeof address === 'string') throw new Error('no port')
    base = `http://127.0.0.1:${address.port}`
  })

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => err ? reject(err) : resolve())
    })
  })

  for (const entry of handlers) {
    void it(`${entry.label} rejects an absolute backslash name with 403 and no outside bytes`, async () => {
      const file = entry.escaping.find((name) => name.startsWith('\\'))!
      const url = base + entry.mount.replace(':file', encodeURIComponent(file))
      const res = await fetch(url)
      const body = await res.text()
      assert.equal(res.status, 403)
      assert.equal(body.includes('CANARY-MARKER-OUTSIDE'), false)
    })
  }
})
